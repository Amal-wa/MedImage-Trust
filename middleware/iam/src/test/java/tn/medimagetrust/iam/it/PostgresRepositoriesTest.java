package tn.medimagetrust.iam.it;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.security.RepositoryTokenRevocationList;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.account.Activation;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.oauth.PasetoGrantTokens;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.rest.LogoutResource;
import tn.medimagetrust.iam.rest.OAuthResource;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Intégration des dépôts Jakarta Data sur PostgreSQL 18 (Testcontainers) : magasin d'iam, liste de révocation de
 * core, audit chaîné, avec les rôles SQL réels (iam_app, revocation_reader, iam_admin). Chaque rôle a sa fabrique
 * Hibernate ({@link IamPersistence}, mêmes entités et réglages que le {@code persistence.xml}). Groupe
 * {@code postgres} : exclu de {@code mvn verify}, lancé par le job « iam (PostgreSQL) » ({@code -Dgroups=postgres}).
 */
@Tag("postgres")
@DisplayName("PostgreSQL 18 (dépôts Jakarta Data) : comptes, compteurs partagés, usage unique, purge, révocation, audit")
class PostgresRepositoriesTest {

    private static PostgresSupport db;
    private static RepositoryIamStore iam;
    private static RepositoryIamStore admin;
    private static EntityManagerFactory iamUnit;
    private static EntityManagerFactory adminUnit;
    private static EntityManagerFactory apiUnit;
    private static EntityManagerFactory noRightsUnit;

    /** Huit connexions : les tests de concurrence ont de vraies transactions simultanées. */
    private static final Map<String, String> POOL = Map.of("hibernate.connection.pool_size", "8");

    private static final String PHC = "$argon2id$v=19$m=19456,t=2,p=1$" + "A".repeat(22) + "$" + "A".repeat(43);

    /** Tenant A : le tenant par défaut créé par la migration ; tenant B : créé par iam_admin. */
    private static UUID tenantA;
    private static UUID tenantB;

    /** Raison du saut si aucune base PostgreSQL n'est disponible (chaque test est alors signalé sauté). */
    private static String unavailable;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        iamUnit = IamPersistence.open(db.jdbcUrl(), db.user("iam"), db.password(), POOL);
        adminUnit = IamPersistence.open(db.jdbcUrl(), db.user("admin"), db.password(), POOL);
        apiUnit = revocationUnit(db.user("api"));
        noRightsUnit = revocationUnit(db.user("aucun"));
        iam = new RepositoryIamStore(() -> iamUnit);
        admin = new RepositoryIamStore(() -> adminUnit);
        tenantA = db.defaultTenant();
        tenantB = UUID.randomUUID();
        admin.createTenant(tenantB, "it-tenant-b");
    }

    /** Unité « revocation » (celle d'api et des filtres d'iam) pour un compte donné. */
    private static EntityManagerFactory revocationUnit(String user) {
        return IamPersistence.open("revocation", IamPersistence.REVOCATION_ENTITIES, db.jdbcUrl(), user,
                db.password(), POOL);
    }

    @org.junit.jupiter.api.BeforeEach
    void requireDatabase() {
        org.junit.jupiter.api.Assumptions.assumeTrue(unavailable == null, unavailable);
    }

    @AfterAll
    static void close() throws Exception {
        for (EntityManagerFactory emf : new EntityManagerFactory[] {iamUnit, adminUnit, apiUnit, noRightsUnit}) {
            if (emf != null) {
                emf.close();
            }
        }
        if (db != null) {
            db.close();
        }
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.MICROS);
    }

    private static UUID newAccount(String login) {
        return newAccount(tenantA, login);
    }

    private static UUID newAccount(UUID tenant, String login) {
        UUID id = UUID.randomUUID();
        admin.createAccount(new Account(tenant, id, login, PHC, new byte[48], false, null, 0, List.of("clinicien"), "H1",
                ThrottlePolicy.State.CLEAR));
        return id;
    }

    @Test
    @DisplayName("Comptes : création par iam_admin seulement ; compteurs remis à jour par iam_app ; login unique")
    void accounts() {
        UUID id = newAccount("it-compte-a");
        assertEquals(id, iam.findAccountByLogin(tenantA, "it-compte-a").orElseThrow().id());
        assertTrue(iam.findAccountByLogin(tenantA, "absent").isEmpty());
        ThrottlePolicy.State s = new ThrottlePolicy.State(3, now(), 1, now().plus(Duration.ofMinutes(1)));
        iam.saveThrottle(tenantA, id, s);
        assertEquals(s, iam.findAccount(tenantA, id).orElseThrow().throttle());
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> iam.createAccount(new Account(tenantA,
                UUID.randomUUID(),
                "it-compte-b", PHC, null, false, null, 0, List.of("clinicien"), "H1", ThrottlePolicy.State.CLEAR)),
                "iam_app n'a pas le droit INSERT sur account");
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> newAccount("it-compte-a"), "login unique");
    }

    @Test
    @DisplayName("TOTP : confirmation puis pas strictement croissant (anti-rejeu atomique, 8 requêtes simultanées)")
    void totpSteps() throws Exception {
        UUID id = newAccount("it-totp");
        assertTrue(iam.confirmTotp(tenantA, id, 100));
        assertFalse(iam.confirmTotp(tenantA, id, 101), "déjà confirmé");
        assertFalse(iam.advanceTotpStep(tenantA, id, 100), "même pas rejoué");
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            results.add(pool.submit(() -> iam.advanceTotpStep(tenantA, id, 101)));
        }
        int accepted = 0;
        for (Future<Boolean> f : results) {
            accepted += f.get() ? 1 : 0;
        }
        pool.shutdown();
        assertEquals(1, accepted, "un seul usage du pas 101");
    }

    @Test
    @DisplayName("Usage unique (codes, rafraîchissement) : un jti inscrit une seule fois sur 8 inscriptions "
            + "simultanées ; vu par api ; api ne peut pas inscrire")
    void usedTokens() throws Exception {
        RepositoryTokenRevocationList writer = new RepositoryTokenRevocationList(() -> iamUnit);
        RepositoryTokenRevocationList reader = new RepositoryTokenRevocationList(() -> apiUnit);
        String jti = "jti-code-" + UUID.randomUUID().toString().substring(0, 16);
        Instant exp = now().plusSeconds(60);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            results.add(pool.submit((Callable<Boolean>) () -> writer.markUsed(tenantA, jti, exp)));
        }
        int fresh = 0;
        for (Future<Boolean> f : results) {
            fresh += f.get() ? 1 : 0;
        }
        pool.shutdown();
        assertEquals(1, fresh, "un seul premier usage");
        assertFalse(writer.markUsed(tenantA, jti, exp), "rejeu reconnu");
        assertTrue(reader.isRevoked(tenantA, jti), "inscription vue par api");
        assertFalse(reader.isRevoked(tenantB, jti), "inscription limitée à son tenant");
        assertThrows(IllegalStateException.class, () -> reader.markUsed(tenantA, "jti-par-api-0000000002", exp),
                "revocation_reader n'inscrit pas");
    }

    private static long admitted(List<Future<Boolean>> attempts) throws Exception {
        long n = 0;
        for (Future<Boolean> f : attempts) {
            n += f.get() ? 1 : 0;
        }
        return n;
    }

    @Test
    @DisplayName("Ralentissement en base : 8 échecs simultanés comptent pour 8 (adresse) ; 8 essais simultanés d'un compte ou d'un "
            + "identifiant, 5 admis ; deux magasins distincts voient les mêmes compteurs")
    void throttleCounters() throws Exception {
        UUID id = newAccount("it-throttle");
        Instant t = now();
        javax.crypto.SecretKey key = hmacKey();
        RepositoryThrottleStore a = new RepositoryThrottleStore(() -> iamUnit, () -> key);
        RepositoryThrottleStore b = new RepositoryThrottleStore(() -> iamUnit, () -> key);
        String ip = "198.51.100." + (1 + new java.security.SecureRandom().nextInt(200));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<?>> results = new ArrayList<>();
        List<Future<Boolean>> account = new ArrayList<>();
        List<Future<Boolean>> login = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            RepositoryThrottleStore s = i % 2 == 0 ? a : b;
            results.add(pool.submit(() -> s.failure(ThrottleStore.Scope.IP, ip, t)));
            account.add(pool.submit(() -> iam.takeAttempt(tenantA, id, t)));
            login.add(pool.submit(() -> s.takeAttempt(ThrottleStore.Scope.LOGIN, "mfa/" + id, t)));
        }
        for (Future<?> f : results) {
            f.get();
        }
        assertEquals(ThrottlePolicy.MAX_FAILURES, admitted(account), "compte : 5 essais admis, pas un de plus");
        assertEquals(ThrottlePolicy.MAX_FAILURES, admitted(login), "identifiant : 5 essais admis, pas un de plus");
        pool.shutdown();
        // 5 essais comptés : attente de 1 min (palier 1) ; les 3 suivants, refusés, ne changent rien.
        ThrottlePolicy.State expected = new ThrottlePolicy.State(0, null, 1, t.plus(ThrottlePolicy.FIRST_WAIT));
        assertEquals(expected, iam.findAccount(tenantA, id).orElseThrow().throttle(), "compte : aucune mise à jour perdue");
        assertEquals(ThrottlePolicy.FIRST_WAIT, a.waitRemaining(ThrottleStore.Scope.IP, ip, t).orElseThrow());
        assertEquals(ThrottlePolicy.FIRST_WAIT, b.waitRemaining(ThrottleStore.Scope.IP, ip, t).orElseThrow(),
                "même compteur vu par l'autre magasin");
        assertTrue(a.waitRemaining(ThrottleStore.Scope.LOGIN, ip, t).isEmpty(), "autre portée");
        b.success(ThrottleStore.Scope.IP, ip);
        assertTrue(a.waitRemaining(ThrottleStore.Scope.IP, ip, t).isEmpty(), "remise à zéro vue par l'autre");
        assertFalse(iam.takeAttempt(tenantA, UUID.randomUUID(), t), "compte inconnu : échec fermé");
        assertFalse(iam.takeAttempt(tenantB, id, t.plus(Duration.ofHours(1))), "compte d'un autre établissement");
        assertTrue(iam.takeAttempt(tenantA, id, t.plus(Duration.ofHours(1))), "attente finie");
        try (Connection c = db.admin();
             PreparedStatement keyed = c.prepareStatement("SELECT count(*) FROM login_throttle WHERE scope = 'IP' "
                     + "AND key_hash = ?");
             PreparedStatement plain = c.prepareStatement("SELECT count(*) FROM login_throttle WHERE "
                     + "key_hash = sha256(convert_to(?, 'UTF8')) OR key_hash = sha256(convert_to(?, 'UTF8'))")) {
            keyed.setBytes(1, RepositoryThrottleStore.keyHash(key, ThrottleStore.Scope.IP, ip));
            assertEquals(1, count(keyed), "clé = HMAC-SHA256(clé secrète, portée:valeur), une seule ligne");
            plain.setString(1, "IP:" + ip);
            plain.setString(2, ip);
            assertEquals(0, count(plain), "aucun SHA-256 simple de l'adresse en base");
        }
        RepositoryThrottleStore otherKey = new RepositoryThrottleStore(() -> iamUnit, PostgresRepositoriesTest::hmacKey);
        assertTrue(otherKey.waitRemaining(ThrottleStore.Scope.IP, ip, t).isEmpty(),
                "autre clé : la ligne n'est pas retrouvée");
        RepositoryThrottleStore down = new RepositoryThrottleStore(() -> {
            throw new IllegalStateException("unité absente");
        }, () -> key);
        assertThrows(RepositoryIamStore.IamStoreException.class,
                () -> down.waitRemaining(ThrottleStore.Scope.IP, ip, t), "échec fermé");
        RepositoryThrottleStore noKey = new RepositoryThrottleStore(() -> iamUnit, () -> {
            throw new IllegalStateException("clé absente");
        });
        assertThrows(RepositoryIamStore.IamStoreException.class,
                () -> noKey.failure(ThrottleStore.Scope.IP, ip, t), "clé HMAC absente : échec fermé");
    }

    private static long count(PreparedStatement ps) throws java.sql.SQLException {
        try (ResultSet rs = ps.executeQuery()) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private static javax.crypto.SecretKey hmacKey() {
        try {
            javax.crypto.KeyGenerator g = javax.crypto.KeyGenerator.getInstance("HmacSHA256");
            g.init(256);
            return g.generateKey();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @DisplayName("Purge (rôle iam_app) : révocations expirées et compteurs inactifs supprimés")
    void purge() throws Exception {
        // Valeurs (tenant, jti, clé) en paramètres liés : aucune valeur dans le texte SQL.
        try (Connection c = db.admin();
             PreparedStatement revoked = c.prepareStatement("INSERT INTO revoked_token (tenant_id, jti, expires_at) "
                     + "VALUES (?, ?, now() - interval '1 hour')");
             PreparedStatement throttle = c.prepareStatement("INSERT INTO login_throttle (tenant_id, key_hash, scope) "
                     + "VALUES (?, sha256(convert_to(?, 'UTF8')), ?)")) {
            revoked.setObject(1, tenantA);
            revoked.setString(2, "purge-expire-0000000001");
            assertEquals(1, revoked.executeUpdate());
            revoked.setObject(1, tenantB);
            revoked.setString(2, "purge-expire-0000000002");
            assertEquals(1, revoked.executeUpdate());
            throttle.setObject(1, TenantIds.PLATFORM);
            throttle.setString(2, "IP:purge");
            throttle.setString(3, "IP");
            assertEquals(1, throttle.executeUpdate());
        }
        assertTrue(iam.purgeExpired() >= 3, "chaque tenant purgé, plateforme comprise");
        RepositoryTokenRevocationList reader = new RepositoryTokenRevocationList(() -> apiUnit);
        assertFalse(reader.isRevoked(tenantA, "purge-expire-0000000001"));
        assertFalse(reader.isRevoked(tenantB, "purge-expire-0000000002"));
    }

    @Test
    @DisplayName("Codes de secours : remplacement, usage unique")
    void recovery() {
        UUID id = newAccount("it-recovery");
        iam.replaceRecoveryCodes(tenantA, id, List.of(PHC, PHC), now());
        List<IamStore.StoredRecoveryCode> codes = iam.unusedRecoveryCodes(tenantA, id);
        assertEquals(2, codes.size());
        assertTrue(iam.unusedRecoveryCodes(tenantB, id).isEmpty(), "codes invisibles depuis un autre tenant");
        assertFalse(iam.useRecoveryCode(tenantB, codes.get(1).id(), now()), "code d'un autre tenant : refusé");
        assertTrue(iam.useRecoveryCode(tenantA, codes.get(0).id(), now()));
        assertFalse(iam.useRecoveryCode(tenantA, codes.get(0).id(), now()), "usage unique");
        iam.replaceRecoveryCodes(tenantA, id, List.of(PHC), now());
        assertEquals(1, iam.unusedRecoveryCodes(tenantA, id).size(), "anciens codes invalidés");
    }

    @Test
    @DisplayName("Révocation (core) : iam écrit, api lit ; api ne peut pas écrire ; base injoignable → révoqué")
    void revocationList() {
        RepositoryTokenRevocationList writer = new RepositoryTokenRevocationList(() -> iamUnit);
        RepositoryTokenRevocationList reader = new RepositoryTokenRevocationList(() -> apiUnit);
        String jti = "jti-revoque-" + UUID.randomUUID().toString().substring(0, 12);
        assertFalse(reader.isRevoked(tenantA, jti));
        writer.revoke(tenantA, jti, now().plusSeconds(300));
        writer.revoke(tenantA, jti, now().plusSeconds(300)); // idempotent
        assertTrue(reader.isRevoked(tenantA, jti));
        assertFalse(reader.isRevoked(tenantB, jti), "révocation dans A sans effet dans B");
        assertThrows(IllegalStateException.class, () -> reader.revoke(tenantA, "jti-par-api-0000000001", now()),
                "revocation_reader n'écrit pas");
        org.postgresql.ds.PGSimpleDataSource absent = new org.postgresql.ds.PGSimpleDataSource();
        absent.setURL("jdbc:postgresql://127.0.0.1:1/absente");
        absent.setConnectTimeout(1);
        try (EntityManagerFactory down = IamPersistence.configuration("revocation",
                IamPersistence.REVOCATION_ENTITIES).property("hibernate.connection.datasource", absent)
                .createEntityManagerFactory()) {
            assertTrue(new RepositoryTokenRevocationList(() -> down).isRevoked(tenantA, "jti-quelconque-00000001"),
                    "échec fermé");
        }
        assertTrue(new RepositoryTokenRevocationList(() -> noRightsUnit).isRevoked(tenantA, "jti-quelconque-00000001"),
                "rôle sans droit : échec fermé");
    }

    @Test
    @DisplayName("Une seule liste : /logout côté iam (rôle iam_app), puis le même jeton vérifié comme api (rôle "
            + "revocation_reader, lecture seule) → 401")
    void logoutSeenByApiReadOnly() throws Exception {
        java.time.Clock clock = java.time.Clock.systemUTC();
        TestSigningKeyProvider keys = new TestSigningKeyProvider(Instant.now().minus(Duration.ofDays(1)));
        java.security.SecureRandom random = new java.security.SecureRandom();
        RepositoryTokenRevocationList writer = new RepositoryTokenRevocationList(() -> iamUnit);
        RepositoryTokenRevocationList apiReader = new RepositoryTokenRevocationList(() -> apiUnit);
        RepositoryAuditSink audit = new RepositoryAuditSink(() -> iamUnit);
        java.util.function.Supplier<java.util.Optional<tn.medimagetrust.common.audit.AuditSink>> auditSupplier =
                () -> java.util.Optional.of(audit);
        java.util.Map<String, String> props = java.util.Map.of(OAuthSettings.ISSUER, "https://iam.medimage.test",
                OAuthSettings.COOKIE_DOMAIN, "medimage.test",
                OAuthSettings.CLIENT_ID, "pwa", OAuthSettings.REDIRECT_URIS, "https://www.medimage.test/callback",
                OAuthSettings.ALLOWED_ORIGINS, "https://www.medimage.test");
        OAuthSettings settings = OAuthSettings.load(props::get).orElseThrow();
        PasswordHasher hasher = new PasswordHasher(new PasswordHasher.Params(1024, 1, 1), random);
        TotpSecretCipher cipher = new TotpSecretCipher(keys::totpKey, random);
        IamComponents components = IamComponents.of(IamComponents.assemble(new IamComponents.Dependencies(settings,
                iam, new RepositoryThrottleStore(() -> iamUnit, keys::throttleKey), keys,
                new PasetoGrantTokens(keys, "pwa", clock, random), writer, writer, hasher, auditSupplier, clock,
                random)));

        // Compte créé par l'outil d'administration (rôle iam_admin).
        UUID id = UUID.randomUUID();
        String loginName = "it-e2e-" + id.toString().substring(0, 8);
        char[] password = UUID.randomUUID().toString().toCharArray();
        byte[] secret = Totp.newSecret(random);
        String phc = hasher.hash(PasswordPolicy.hashInput(java.nio.CharBuffer.wrap(password)));
        admin.createAccount(new Account(tenantA, id, loginName, phc, cipher.seal(id, secret), false, null, 0,
                List.of("clinicien"), "H1", ThrottlePolicy.State.CLEAR));

        byte[] v = new byte[32];
        random.nextBytes(v);
        String verifier = tn.medimagetrust.common.token.Base64Url.encode(v);
        OAuthResource resource = new OAuthResource(components, clock);
        jakarta.ws.rs.core.Response auth = resource.authorize(TestSupport.form("response_type", "code", "client_id",
                "pwa", "redirect_uri", "https://www.medimage.test/callback", "state", "etat-" + UUID.randomUUID(),
                "code_challenge", Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant",
                tenantA.toString(), "username", loginName,
                "password", new String(password),
                "totp", Totp.code(secret, Totp.step(clock.instant()))), TestSupport.connection("192.0.2.10"));
        assertEquals(303, auth.getStatus());
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("code=([^&]+)")
                .matcher(auth.getHeaderString("Location"));
        assertTrue(m.find());
        jakarta.ws.rs.core.Response token = resource.token(TestSupport.form("grant_type", "authorization_code",
                "client_id", "pwa", "code", m.group(1), "redirect_uri", "https://www.medimage.test/callback",
                "code_verifier", verifier), TestSupport.headers());
        assertEquals(200, token.getStatus());
        java.util.regex.Matcher a = java.util.regex.Pattern.compile("\"access_token\":\"([^\"]+)\"")
                .matcher((String) token.getEntity());
        assertTrue(a.find());
        String access = a.group(1);
        String fingerprint = token.getCookies().get(tn.medimagetrust.common.security.FingerprintCookie.NAME).getValue();
        String refresh = token.getCookies().get("__Host-mit-refresh").getValue();

        // Configuration d'api : vérification par core, liste lue avec le rôle en lecture seule.
        tn.medimagetrust.common.security.AuthenticationFilter apiFilter =
                new tn.medimagetrust.common.security.AuthenticationFilter(
                        tn.medimagetrust.common.security.SecurityConfiguration.of("https://iam.medimage.test",
                                "medimage-api", pid -> keys.find(pid, clock.instant())),
                        () -> java.util.Optional.of(apiReader), auditSupplier, clock);
        IamFixture.ApiRequest before = new IamFixture.ApiRequest(access, fingerprint);
        apiFilter.filter(before.context());
        assertEquals(200, before.whoamiStatus(), "jeton valide vu par api");

        jakarta.ws.rs.core.Response out = new LogoutResource(components).logout(TestSupport.headers(
                "Authorization", "Bearer " + access, "Cookie", "__Host-mit-refresh=" + refresh,
                "Origin", "https://www.medimage.test"));
        assertEquals(200, out.getStatus());

        IamFixture.ApiRequest after = new IamFixture.ApiRequest(access, fingerprint);
        apiFilter.filter(after.context());
        assertEquals(401, after.whoamiStatus(), "même jeton après /logout : 401 côté api");
        assertThrows(IllegalStateException.class,
                () -> apiReader.revoke(tenantA, "jti-api-en-lecture-0001", Instant.now().plusSeconds(60)),
                "api ne peut pas écrire dans la liste");
    }

    @Test
    @DisplayName("Isolation (Hibernate @TenantId + sécurité au niveau des lignes) : même identifiant dans deux tenants ; "
            + "compte de A introuvable depuis B ; sans tenant de session, aucune ligne")
    void tenantIsolation() throws Exception {
        UUID inA = newAccount(tenantA, "it-meme-login");
        UUID inB = newAccount(tenantB, "it-meme-login");
        assertEquals(inA, iam.findAccountByLogin(tenantA, "it-meme-login").orElseThrow().id());
        assertEquals(inB, iam.findAccountByLogin(tenantB, "it-meme-login").orElseThrow().id());
        assertEquals(tenantB, iam.findAccount(tenantB, inB).orElseThrow().tenant());
        assertTrue(iam.findAccount(tenantB, inA).isEmpty(), "compte de A introuvable depuis B");
        assertFalse(iam.advanceTotpStep(tenantB, inA, 1), "écriture depuis B sans effet sur A");
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> newAccount(tenantB, "it-meme-login"),
                "identifiant unique dans son tenant");
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> admin.createAccount(new Account(tenantB,
                inA, "it-autre-login", PHC, null, false, null, 0, List.of("clinicien"), "H1",
                ThrottlePolicy.State.CLEAR)), "identifiant de compte unique");
        assertEquals(java.util.Optional.of(new IamStore.TenantInfo(tenantB, "it-tenant-b", true)),
                iam.findTenant(tenantB));
        assertTrue(iam.findTenant(UUID.randomUUID()).isEmpty());
        // Sous Hibernate : la sécurité au niveau des lignes seule, avec le rôle d'iam.
        try (Connection c = db.dataSource("iam").getConnection()) {
            c.setAutoCommit(false);
            assertEquals(0, countAccounts(c), "sans tenant de session : aucune ligne");
            try (PreparedStatement set = c.prepareStatement("SELECT set_config('medimage.tenant_id', ?, true)")) {
                set.setString(1, tenantB.toString());
                set.execute();
            }
            try (PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM account WHERE id = ?")) {
                ps.setObject(1, inA);
                assertEquals(0, count(ps), "tenant B en session : le compte de A est invisible");
                ps.setObject(1, inB);
                assertEquals(1, count(ps));
            }
            c.rollback();
        }
    }

    private static long countAccounts(Connection c) throws java.sql.SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM account")) {
            return count(ps);
        }
    }

    @Test
    @DisplayName("Audit (iam) : entrées acceptées par le trigger (même hash que Java), 4 écrivains × 10, chaîne continue")
    void auditChain() throws Exception {
        long before;
        try (Connection c = db.admin();
             PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM audit_log WHERE tenant_id = ?")) {
            ps.setObject(1, tenantA);
            before = count(ps);
        }
        RepositoryAuditSink sink = new RepositoryAuditSink(() -> iamUnit);
        sink.record(new AuditEvent(tenantA, AuditEventType.LOGIN_SUCCESS, now(), "none", "u-1", null,
                AuditOutcome.SUCCESS, "amr_pwd_otp_mfa"));
        sink.record(new AuditEvent(tenantB, AuditEventType.LOGIN_SUCCESS, now(), "none", "u-2", null,
                AuditOutcome.SUCCESS, "amr_pwd_otp_mfa"));
        ExecutorService pool = Executors.newFixedThreadPool(4);
        List<Future<?>> writes = new ArrayList<>();
        for (int w = 0; w < 4; w++) {
            writes.add(pool.submit(() -> {
                for (int i = 0; i < 10; i++) {
                    sink.record(new AuditEvent(tenantA, AuditEventType.LOGIN_FAILURE, now(), "none", "anonymous",
                            null, AuditOutcome.FAILURE, "bad_credentials"));
                }
            }));
        }
        for (Future<?> f : writes) {
            f.get();
        }
        pool.shutdown();
        try (Connection c = db.admin();
             PreparedStatement ps = c.prepareStatement("SELECT seq, ts_ms, type, actor, resource, result, corr, digest, "
                     + "prev_hash, entry_hash FROM audit_log WHERE tenant_id = ? ORDER BY seq")) {
            ps.setObject(1, tenantA);
            ResultSet rs = ps.executeQuery();
            byte[] prev = AuditChainFormat.genesis(tenantA);
            long expected = 1;
            while (rs.next()) {
                assertEquals(expected++, rs.getLong(1));
                AuditChainFormat.Entry e = new AuditChainFormat.Entry(rs.getLong(1), rs.getLong(2), rs.getString(3),
                        rs.getString(4), rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8));
                assertArrayEquals(prev, rs.getBytes(9));
                assertArrayEquals(AuditChainFormat.entryHash(prev, e), rs.getBytes(10));
                prev = rs.getBytes(10);
            }
            assertEquals(before + 41 + 1, expected, "41 entrées de plus, seq contigus depuis 1");
            rs.close();
            ps.setObject(1, tenantB);
            try (ResultSet b = ps.executeQuery()) {
                assertTrue(b.next());
                assertEquals(1, b.getLong(1), "tenant B : sa propre chaîne, depuis seq 1");
                assertArrayEquals(AuditChainFormat.genesis(tenantB), b.getBytes(9), "genèse propre au tenant B");
            }
        }
        RepositoryAuditSink noRights = new RepositoryAuditSink(() -> unitWithoutAuditRights(db.user("aucun")));
        assertThrows(IllegalStateException.class, () -> noRights.record(new AuditEvent(tenantA,
                AuditEventType.LOGIN_SUCCESS, now(), "none", "u-1", null, AuditOutcome.SUCCESS, "x")),
                "écriture refusée : exception, jamais silence");
    }

    /** Fabrique de l'unité iam (entité d'audit comprise) sur un compte sans aucun rôle, donc sans droit sur audit_log. */
    private static EntityManagerFactory unitWithoutAuditRights(String user) {
        return IamPersistence.open(db.jdbcUrl(), user, db.password(), Map.of());
    }

    /** Requête constante refusée (42501) à la connexion de WildFly, telle quelle ou réduite à l'un de ses rôles ; valeurs liées. */
    private static void refusedToWildFly(String role, String sql, Object... values) {
        java.sql.SQLException e = assertThrows(java.sql.SQLException.class, () -> {
            try (Connection c = java.sql.DriverManager.getConnection(db.jdbcUrl(), db.user("iam"), db.password())) {
                try (PreparedStatement set = c.prepareStatement("SELECT set_config('medimage.tenant_id', ?, false)")) {
                    set.setString(1, tenantA.toString());
                    set.execute();
                }
                if (role != null) {
                    PostgresSupport.setRole(c, role);
                }
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    for (int i = 0; i < values.length; i++) {
                        ps.setObject(i + 1, values[i]);
                    }
                    ps.execute();
                }
            }
        }, sql);
        assertEquals("42501", e.getSQLState(), sql);
    }

    private static Activation activation(UUID account, UUID by, Activation.Purpose purpose, Instant at) {
        return new Activation(UUID.randomUUID(), account, purpose, PHC, by, at, at.plus(Activation.VALIDITY),
                "0123456789abcdef");
    }

    @Test
    @DisplayName("Comptes par l'API (V11) : compte à activer, code unique, activation, réinitialisation, liste cloisonnée")
    void accountApiLifecycle() {
        UUID by = newAccount("v11-emetteur");
        UUID id = UUID.randomUUID();
        Instant t = now();
        Activation first = activation(id, by, Activation.Purpose.CREATION, t);
        assertTrue(iam.createPendingAccount(tenantA, "v11-cible", List.of("clinicien", "specialiste"), "H1", first));
        assertFalse(iam.createPendingAccount(tenantA, "v11-cible", List.of("clinicien"), "H1",
                activation(UUID.randomUUID(), by, Activation.Purpose.CREATION, t)), "identifiant pris");
        Account pending = iam.findAccount(tenantA, id).orElseThrow();
        assertFalse(pending.activated());
        assertEquals(List.of("clinicien", "specialiste"), pending.roles());
        assertEquals(List.of(first), iam.openActivations(tenantA, List.of(id, by)));
        assertEquals(List.of(), iam.openActivations(tenantB, List.of(id)), "autre tenant");
        assertFalse(iam.issueActivation(tenantA, activation(id, by, Activation.Purpose.SECOND_FACTOR, t),
                        IamStore.Reset.SECOND_FACTOR),
                "jamais activé : aucune réinitialisation");

        byte[] sealed = new byte[48];
        sealed[0] = 3;
        iam.setPendingTotp(tenantA, id, sealed);
        assertFalse(iam.activatePendingTotp(tenantA, id, sealed, sealed, 5), "enrôlement par session impossible");
        assertFalse(iam.completeActivation(tenantA, first, new byte[48], 5, PHC, List.of(PHC), t), "attente changée");
        assertFalse(iam.completeActivation(tenantA, first, sealed, 5, PHC, List.of(PHC), first.expiresAt()), "échu");
        assertFalse(iam.completeActivation(tenantB, first, sealed, 5, PHC, List.of(PHC), t), "autre tenant");
        assertFalse(iam.findAccount(tenantA, id).orElseThrow().activated(), "rien n'est changé par un refus");
        assertTrue(iam.completeActivation(tenantA, first, sealed, 5, PHC, List.of(PHC, PHC), t));
        assertFalse(iam.completeActivation(tenantA, first, sealed, 5, PHC, List.of(PHC), t), "usage unique");
        Account active = iam.findAccount(tenantA, id).orElseThrow();
        assertTrue(active.activated() && active.totpConfirmed());
        assertEquals(5, active.totpLastStep());
        assertEquals(2, iam.unusedRecoveryCodes(tenantA, id).size());

        Instant reset = t.plusSeconds(60);
        Activation second = activation(id, by, Activation.Purpose.SECOND_FACTOR, reset);
        assertTrue(iam.issueActivation(tenantA, second, IamStore.Reset.SECOND_FACTOR));
        Account cleared = iam.findAccount(tenantA, id).orElseThrow();
        assertFalse(cleared.activated() || cleared.totpConfirmed());
        assertEquals(PHC, cleared.passwordPhc(), "mot de passe gardé");
        assertEquals(reset, cleared.sessionsFrom());
        assertTrue(iam.unusedRecoveryCodes(tenantA, id).isEmpty());
        Activation third = activation(id, by, Activation.Purpose.SECOND_FACTOR, reset);
        assertTrue(iam.issueActivation(tenantA, third, IamStore.Reset.NONE));
        assertEquals(List.of(third), iam.openActivations(tenantA, List.of(id)), "l'ancien code est fermé");

        assertTrue(iam.updateAccess(cleared, List.of("chercheur"), true, reset));
        assertFalse(iam.updateAccess(cleared, List.of("clinicien"), false, reset), "état lu périmé");
        assertFalse(iam.issueActivation(tenantA, activation(id, by, Activation.Purpose.SECOND_FACTOR, reset),
                        IamStore.Reset.NONE),
                "désactivé");
        admin.createAccount(new Account(tenantA, UUID.randomUUID(), "v11-robot", PHC, new byte[48], false, null, 0,
                List.of("service"), "H1", ThrottlePolicy.State.CLEAR));
        List<String> logins = new ArrayList<>();
        String after = "";
        for (List<Account> page = iam.listAccounts(tenantA, after, 2); !page.isEmpty();
                page = iam.listAccounts(tenantA, after, 2)) {
            page.forEach(a -> logins.add(a.login()));
            after = logins.getLast();
        }
        assertTrue(logins.containsAll(List.of("v11-cible", "v11-emetteur")));
        assertFalse(logins.contains("v11-robot"), "compte de service absent de la liste");
        assertEquals(logins.stream().distinct().count(), logins.size(), "aucun doublon entre les pages");
        assertTrue(iam.listAccounts(tenantB, "", 100).stream().noneMatch(a -> a.login().startsWith("v11-")));
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> admin.createPendingAccount(tenantA, "v11-outil",
                List.of("clinicien"), "H1", activation(UUID.randomUUID(), by, Activation.Purpose.CREATION, t)),
                "iam_admin n'émet pas de code");
    }

    @Test
    @DisplayName("État des sessions (V12) : api voit la désactivation dès la transaction finie ; ni compte inconnu, ni autre "
            + "tenant ; base injoignable ou droit absent : fermée ; api ne lit rien d'autre du compte")
    void sessionState() {
        RepositoryTokenRevocationList reader = new RepositoryTokenRevocationList(() -> apiUnit);
        UUID id = newAccount("v12-sessions");
        String sub = id.toString();
        Instant opened = now().minusSeconds(60);
        assertFalse(reader.isSessionClosed(tenantA, sub, opened, 1));
        assertTrue(reader.isSessionClosed(tenantB, sub, opened, 1), "autre tenant");
        assertTrue(reader.isSessionClosed(tenantA, UUID.randomUUID().toString(), opened, 1), "compte inconnu");
        assertTrue(reader.isSessionClosed(tenantA, "pas-un-uuid", opened, 1));

        Account a = iam.findAccount(tenantA, id).orElseThrow();
        Instant closing = now();
        assertTrue(iam.updateAccess(a, a.roles(), true, closing));
        assertTrue(reader.isSessionClosed(tenantA, sub, opened, 1), "désactivé");
        assertTrue(reader.isSessionClosed(tenantA, sub, closing.plusSeconds(1), 1), "désactivé, quelle que soit la session");
        a = iam.findAccount(tenantA, id).orElseThrow();
        assertTrue(iam.updateAccess(a, a.roles(), false, now()));
        assertTrue(reader.isSessionClosed(tenantA, sub, opened, 1), "réactivé : ancienne session fermée");
        assertFalse(reader.isSessionClosed(tenantA, sub, closing, 1), "réactivé : nouvelle session");
        for (String column : List.of("login", "roles", "etab", "password_phc", "totp_secret_enc")) {
            java.sql.SQLException e = assertThrows(java.sql.SQLException.class, () -> {
                try (Connection c = db.admin(); java.sql.Statement st = c.createStatement()) {
                    st.execute("SET ROLE revocation_reader");
                    st.execute("SELECT " + column + " FROM account");
                }
            }, column);
            assertEquals("42501", e.getSQLState(), column);
        }
        assertTrue(new RepositoryTokenRevocationList(() -> {
            throw new IllegalStateException("base injoignable");
        }).isSessionClosed(tenantA, sub, closing, 1), "échec fermé");
    }

    @Test
    @DisplayName("Version des rôles (V13) : +1 à chaque changement, jamais choisie par l'appelant ; api refuse aussitôt un jeton de "
            + "l'ancienne version, même si le rôle retiré revient")
    void rolesVersion() throws Exception {
        RepositoryTokenRevocationList reader = new RepositoryTokenRevocationList(() -> apiUnit);
        UUID id = newAccount("v13-roles");
        String sub = id.toString();
        Instant opened = now().minusSeconds(60);
        Account a = iam.findAccount(tenantA, id).orElseThrow();
        assertEquals(1, a.rolesVersion());
        assertFalse(reader.isSessionClosed(tenantA, sub, opened, 1));
        assertTrue(reader.isSessionClosed(tenantA, sub, opened, null), "version absente");
        assertTrue(reader.isSessionClosed(tenantA, sub, opened, 2), "version jamais émise");

        assertTrue(iam.updateAccess(a, List.of("chercheur"), false, now()));
        assertTrue(reader.isSessionClosed(tenantA, sub, opened, 1), "ancien jeton");
        assertFalse(reader.isSessionClosed(tenantA, sub, opened, 2), "même session, nouveaux rôles");
        a = iam.findAccount(tenantA, id).orElseThrow();
        assertEquals(2, a.rolesVersion());
        assertTrue(iam.updateAccess(a, List.of("clinicien"), false, now()));
        assertTrue(reader.isSessionClosed(tenantA, sub, opened, 1), "rôle rendu : l'ancien jeton reste refusé");
        a = iam.findAccount(tenantA, id).orElseThrow();
        assertEquals(3, a.rolesVersion());
        assertTrue(iam.updateAccess(a, a.roles(), false, now()));
        assertEquals(3, iam.findAccount(tenantA, id).orElseThrow().rolesVersion(), "mêmes rôles : version gardée");
    }

    @Test
    @DisplayName("Mot de passe oublié (V12) : même compte et même historique ; mot de passe et second facteur retirés par la seule "
            + "fonction dédiée ; WildFly n'écrit jamais un mot de passe par iam_account_manager")
    void forgottenPassword() throws Exception {
        UUID by = newAccount("v12-emetteur");
        UUID id = newAccount("v12-oubli");
        iam.replaceRecoveryCodes(tenantA, id, List.of(PHC, PHC), now());
        Account before = iam.findAccount(tenantA, id).orElseThrow();
        Instant t = now();
        assertFalse(iam.issueActivation(tenantB, activation(id, by, Activation.Purpose.PASSWORD, t), IamStore.Reset.PASSWORD),
                "autre tenant");
        Activation forgotten = activation(id, by, Activation.Purpose.PASSWORD, t);
        assertTrue(iam.issueActivation(tenantA, forgotten, IamStore.Reset.PASSWORD));
        Account after = iam.findAccount(tenantA, id).orElseThrow();
        assertEquals(null, after.passwordPhc());
        assertFalse(after.activated() || after.totpConfirmed());
        assertEquals(t, after.sessionsFrom());
        assertEquals(List.of(before.login(), before.roles(), before.etab()), List.of(after.login(), after.roles(), after.etab()));
        assertTrue(iam.unusedRecoveryCodes(tenantA, id).isEmpty());
        assertEquals(List.of(forgotten), iam.openActivations(tenantA, List.of(id)), "origine et usage relus");
        assertFalse(iam.issueActivation(tenantA, activation(id, by, Activation.Purpose.PASSWORD, t), IamStore.Reset.PASSWORD),
                "déjà retiré : le code se renouvelle");

        byte[] sealed = new byte[48];
        sealed[0] = 9;
        iam.setPendingTotp(tenantA, id, sealed);
        assertTrue(iam.completeActivation(tenantA, forgotten, sealed, 50, PHC, List.of(PHC), t));
        Account renewed = iam.findAccount(tenantA, id).orElseThrow();
        assertTrue(renewed.activated());
        assertFalse(renewed.allowsSession(t.minusSeconds(1)), "session d'avant");
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM recovery_code WHERE account_id = ?")) {
            ps.setObject(1, id);
            assertEquals(3, count(ps), "anciens codes gardés, inutilisables");
        }
        assertTrue(iam.setDisabled(tenantA, id, true, now()));
        assertFalse(iam.issueActivation(tenantA, activation(id, by, Activation.Purpose.PASSWORD, t), IamStore.Reset.PASSWORD),
                "désactivé");
        refusedToWildFly("iam_account_manager", "UPDATE account SET password_phc = NULL");
        refusedToWildFly("iam_account_manager", "UPDATE account SET password_phc = ?", PHC);
        refusedToWildFly("iam_app", "SELECT iam_forget_password(?)", id);
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> admin.issueActivation(tenantA,
                activation(by, id, Activation.Purpose.PASSWORD, t), IamStore.Reset.PASSWORD), "iam_admin n'émet pas de code");
    }

    @Test
    @DisplayName("Un code d'activation présenté huit fois en même temps ne sert qu'une fois")
    void activationIsSingleUseUnderConcurrency() throws Exception {
        UUID by = newAccount("v11-emetteur-2");
        UUID id = UUID.randomUUID();
        Instant t = now();
        Activation a = activation(id, by, Activation.Purpose.CREATION, t);
        assertTrue(iam.createPendingAccount(tenantA, "v11-course", List.of("clinicien"), "H1", a));
        byte[] sealed = new byte[48];
        iam.setPendingTotp(tenantA, id, sealed);
        List<Callable<Boolean>> tasks = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            tasks.add(() -> iam.completeActivation(tenantA, a, sealed, 7, PHC, List.of(PHC), t));
        }
        int won = 0;
        try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
            for (Future<Boolean> r : pool.invokeAll(tasks)) {
                won += r.get() ? 1 : 0;
            }
        }
        assertEquals(1, won);
        assertEquals(1, iam.unusedRecoveryCodes(tenantA, id).size());
    }

    @Test
    @DisplayName("Administration des comptes (V6) : iam_admin désactive, réactive et renouvelle le second facteur, avec "
            + "son audit ; ni le mot de passe ni rien d'autre ; iam_app ne peut pas désactiver")
    void accountAdministrationRights() {
        UUID id = newAccount("it-admin-cible");
        admin.createRecoveryCodes(tenantA, id, List.of(PHC, PHC));
        // Désactivation par l'outil (audit d'abord, par app_role), vue par iam.
        tn.medimagetrust.iam.audit.data.RepositoryAuditSink audit =
                new tn.medimagetrust.iam.audit.data.RepositoryAuditSink(() -> adminUnit);
        tn.medimagetrust.iam.cli.AccountAdminAccess.disable(admin, audit, tenantA, "it-admin-cible");
        assertTrue(iam.findAccount(tenantA, id).orElseThrow().disabled(), "désactivé, vu par iam");
        assertTrue(admin.setDisabled(tenantA, id, false, now()));
        assertFalse(iam.findAccount(tenantA, id).orElseThrow().disabled(), "réactivé");
        // Nouveau second facteur : secret neuf non confirmé, anciens codes invalidés, nouveaux codes.
        assertTrue(iam.confirmTotp(tenantA, id, 10));
        byte[] sealed = new byte[48];
        sealed[0] = 7;
        assertTrue(admin.resetSecondFactor(tenantA, id, sealed, List.of(PHC), now()));
        Account after = iam.findAccount(tenantA, id).orElseThrow();
        assertFalse(after.totpConfirmed(), "secret en attente de la première connexion");
        assertArrayEquals(sealed, after.totpSecretEnc());
        assertEquals(10, after.totpLastStep(), "pas TOTP inchangé : aucun rejeu possible");
        assertEquals(1, iam.unusedRecoveryCodes(tenantA, id).size(), "anciens codes invalidés, un code neuf");
        // Droits limités : iam_admin ne touche pas au mot de passe ; iam_app ne désactive pas.
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> admin.updatePassword(tenantA, id, PHC),
                "iam_admin sans UPDATE sur password_phc");
        // La connexion de WildFly désactive un compte par le seul rôle iam_account_manager (V11), jamais par iam_app ;
        // elle ne change ni l'unité, ni l'identifiant, et ne crée pas de compte avec un mot de passe.
        refusedToWildFly("iam_app", "UPDATE account SET disabled = true");
        refusedToWildFly("iam_app", "UPDATE account SET roles = '{administrateur}'");
        refusedToWildFly(null, "UPDATE account SET etab = 'H9'");
        refusedToWildFly(null, "UPDATE account SET login = 'autre-nom'");
        refusedToWildFly(null, "DELETE FROM account");
        refusedToWildFly(null, "INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES "
                + "(gen_random_uuid(), ?, 'it-avec-mdp', ?, '{clinicien}', 'H1')", tenantA, PHC);
        assertTrue(iam.setDisabled(tenantA, id, true, now()));
        assertTrue(iam.setDisabled(tenantA, id, false, now()));
        assertFalse(admin.setDisabled(tenantB, id, true, now()), "autre tenant : compte invisible (sécurité au niveau des lignes)");
    }
}
