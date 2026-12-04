package tn.medimagetrust.iam.it;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.security.RepositoryTokenRevocationList;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.mfa.MfaService;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.LoginService;
import tn.medimagetrust.iam.oauth.OAuthService;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.oauth.TokenIssuer;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.rest.LogoutResource;
import tn.medimagetrust.iam.rest.OAuthResource;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.MemoryThrottle;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.security.MessageDigest;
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
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Intégration des dépôts Jakarta Data sur PostgreSQL 18 (Testcontainers) : magasin d'iam, liste de révocation de
 * core, audit chaîné, avec les rôles SQL réels (iam_app, revocation_reader, iam_admin). Chaque rôle a sa fabrique
 * Hibernate ({@link IamPersistence}, mêmes entités et réglages que le {@code persistence.xml}). Groupe
 * {@code postgres} : exclu de {@code mvn verify}, lancé par le job « iam (PostgreSQL) » ({@code -Dgroups=postgres}).
 */
@Tag("postgres")
@DisplayName("PostgreSQL 18 (dépôts Jakarta Data) : comptes, compteurs, codes, rafraîchissement, révocation, audit")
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

    private static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }

    private static UUID newAccount(String login) {
        UUID id = UUID.randomUUID();
        admin.createAccount(new Account(id, login, PHC, new byte[48], false, null, 0, List.of("clinicien"), "H1",
                ThrottlePolicy.State.CLEAR));
        return id;
    }

    @Test
    @DisplayName("Comptes : création par iam_admin seulement ; compteurs remis à jour par iam_app ; login unique")
    void accounts() {
        UUID id = newAccount("it-compte-a");
        assertEquals(id, iam.findAccountByLogin("it-compte-a").orElseThrow().id());
        assertTrue(iam.findAccountByLogin("absent").isEmpty());
        ThrottlePolicy.State s = new ThrottlePolicy.State(3, now(), 1, now().plus(Duration.ofMinutes(1)));
        iam.saveThrottle(id, s);
        assertEquals(s, iam.findAccount(id).orElseThrow().throttle());
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> iam.createAccount(new Account(UUID.randomUUID(),
                "it-compte-b", PHC, null, false, null, 0, List.of("clinicien"), "H1", ThrottlePolicy.State.CLEAR)),
                "iam_app n'a pas le droit INSERT sur account");
        assertThrows(RepositoryIamStore.IamStoreException.class, () -> newAccount("it-compte-a"), "login unique");
    }

    @Test
    @DisplayName("TOTP : confirmation puis pas strictement croissant (anti-rejeu atomique, 8 requêtes simultanées)")
    void totpSteps() throws Exception {
        UUID id = newAccount("it-totp");
        assertTrue(iam.confirmTotp(id, 100));
        assertFalse(iam.confirmTotp(id, 101), "déjà confirmé");
        assertFalse(iam.advanceTotpStep(id, 100), "même pas rejoué");
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<Boolean>> results = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            results.add(pool.submit(() -> iam.advanceTotpStep(id, 101)));
        }
        int accepted = 0;
        for (Future<Boolean> f : results) {
            accepted += f.get() ? 1 : 0;
        }
        pool.shutdown();
        assertEquals(1, accepted, "un seul usage du pas 101");
    }

    @Test
    @DisplayName("Code d'autorisation : premier usage, rejeu reconnu, inconnu ; une seule consommation sur 8 simultanées")
    void authCodes() throws Exception {
        UUID id = newAccount("it-code");
        byte[] hash = sha256("code-" + UUID.randomUUID());
        Instant t = now();
        iam.insertAuthCode(new IamStore.AuthCode(hash, id, "pwa", "https://www.medimage.test/callback", "A".repeat(43),
                t, List.of("pwd", "otp", "mfa"), t.plusSeconds(60), null, null, null, null));
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Future<IamStore.CodeUse>> results = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            results.add(pool.submit((Callable<IamStore.CodeUse>) () -> iam.consumeAuthCode(hash, now())));
        }
        int fresh = 0;
        for (Future<IamStore.CodeUse> f : results) {
            fresh += f.get() instanceof IamStore.CodeUse.Fresh ? 1 : 0;
        }
        pool.shutdown();
        assertEquals(1, fresh);
        UUID family = UUID.randomUUID();
        iam.recordCodeIssue(hash, family, "jti-code-0000000000001", t.plusSeconds(300));
        IamStore.CodeUse replay = iam.consumeAuthCode(hash, now());
        assertEquals(family, assertInstanceOf(IamStore.CodeUse.Replayed.class, replay).code().familyId());
        assertInstanceOf(IamStore.CodeUse.Unknown.class, iam.consumeAuthCode(sha256("autre"), now()));
    }

    @Test
    @DisplayName("Rafraîchissement : rotation, réutilisation reconnue, révocation de la famille avec ses jetons d'accès")
    void refreshFamily() throws Exception {
        UUID id = newAccount("it-refresh");
        UUID family = UUID.randomUUID();
        Instant t = now();
        byte[] h1 = sha256("r1-" + family);
        byte[] h2 = sha256("r2-" + family);
        for (byte[] h : new byte[][] {h1, h2}) {
            iam.insertRefreshToken(new IamStore.RefreshToken(h, family, id, "pwa", t, List.of("pwd", "otp", "mfa"), t,
                    t.plus(Duration.ofMinutes(15)), t.plus(Duration.ofHours(8)), null, null, null, null));
        }
        iam.recordRefreshAccess(h1, "jti-refresh-000000001", t.plusSeconds(300));
        iam.recordRefreshAccess(h2, "jti-refresh-000000002", t.plusSeconds(300));
        assertInstanceOf(IamStore.RefreshUse.Fresh.class, iam.useRefreshToken(h1, now()));
        assertInstanceOf(IamStore.RefreshUse.Reused.class, iam.useRefreshToken(h1, now()));
        List<IamStore.IssuedAccess> revoked = iam.revokeFamily(family, now());
        assertEquals(2, revoked.size());
        assertInstanceOf(IamStore.RefreshUse.Reused.class, iam.useRefreshToken(h2, now()), "famille révoquée");
    }

    @Test
    @DisplayName("Codes de secours : remplacement, usage unique")
    void recovery() {
        UUID id = newAccount("it-recovery");
        iam.replaceRecoveryCodes(id, List.of(PHC, PHC), now());
        List<IamStore.StoredRecoveryCode> codes = iam.unusedRecoveryCodes(id);
        assertEquals(2, codes.size());
        assertTrue(iam.useRecoveryCode(codes.get(0).id(), now()));
        assertFalse(iam.useRecoveryCode(codes.get(0).id(), now()), "usage unique");
        iam.replaceRecoveryCodes(id, List.of(PHC), now());
        assertEquals(1, iam.unusedRecoveryCodes(id).size(), "anciens codes invalidés");
    }

    @Test
    @DisplayName("Révocation (core) : iam écrit, api lit ; api ne peut pas écrire ; base injoignable → révoqué")
    void revocationList() {
        RepositoryTokenRevocationList writer = new RepositoryTokenRevocationList(() -> iamUnit);
        RepositoryTokenRevocationList reader = new RepositoryTokenRevocationList(() -> apiUnit);
        String jti = "jti-revoque-" + UUID.randomUUID().toString().substring(0, 12);
        assertFalse(reader.isRevoked(jti));
        writer.revoke(jti, now().plusSeconds(300));
        writer.revoke(jti, now().plusSeconds(300)); // idempotent
        assertTrue(reader.isRevoked(jti));
        assertThrows(IllegalStateException.class, () -> reader.revoke("jti-par-api-0000000001", now()),
                "revocation_reader n'écrit pas");
        org.postgresql.ds.PGSimpleDataSource absent = new org.postgresql.ds.PGSimpleDataSource();
        absent.setURL("jdbc:postgresql://127.0.0.1:1/absente");
        absent.setConnectTimeout(1);
        try (EntityManagerFactory down = IamPersistence.configuration("revocation",
                IamPersistence.REVOCATION_ENTITIES).property("hibernate.connection.datasource", absent)
                .createEntityManagerFactory()) {
            assertTrue(new RepositoryTokenRevocationList(() -> down).isRevoked("jti-quelconque-00000001"),
                    "échec fermé");
        }
        assertTrue(new RepositoryTokenRevocationList(() -> noRightsUnit).isRevoked("jti-quelconque-00000001"),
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
        LoginService login = new LoginService(iam, hasher, cipher, new MemoryThrottle(), new MemoryThrottle(),
                auditSupplier, clock);
        TokenIssuer issuer = new TokenIssuer(settings, keys, auditSupplier, clock, random);
        OAuthService oauth = new OAuthService(settings, iam, login, issuer, keys, writer, auditSupplier, clock, random);
        IamComponents components = IamComponents.of(new IamComponents.Services(oauth,
                new MfaService(iam, cipher, hasher, auditSupplier, clock, random, "MedImage-Trust"), keys, settings));

        // Compte créé par l'outil d'administration (rôle iam_admin).
        UUID id = UUID.randomUUID();
        String loginName = "it-e2e-" + id.toString().substring(0, 8);
        char[] password = UUID.randomUUID().toString().toCharArray();
        byte[] secret = Totp.newSecret(random);
        String phc = hasher.hash(PasswordPolicy.hashInput(java.nio.CharBuffer.wrap(password)));
        admin.createAccount(new Account(id, loginName, phc, cipher.seal(id, secret), false, null, 0, List.of("clinicien"), "H1", ThrottlePolicy.State.CLEAR));

        byte[] v = new byte[32];
        random.nextBytes(v);
        String verifier = tn.medimagetrust.common.token.Base64Url.encode(v);
        OAuthResource resource = new OAuthResource(components, clock);
        jakarta.ws.rs.core.Response auth = resource.authorize(TestSupport.form("response_type", "code", "client_id",
                "pwa", "redirect_uri", "https://www.medimage.test/callback", "state", "etat-" + UUID.randomUUID(),
                "code_challenge", Pkce.challengeOf(verifier), "code_challenge_method", "S256", "username", loginName,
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
                () -> apiReader.revoke("jti-api-en-lecture-0001", Instant.now().plusSeconds(60)),
                "api ne peut pas écrire dans la liste");
    }

    @Test
    @DisplayName("Audit (iam) : entrées acceptées par le trigger (même hash que Java), 4 écrivains × 10, chaîne continue")
    void auditChain() throws Exception {
        long before;
        try (Connection c = db.admin();
             PreparedStatement ps = c.prepareStatement("SELECT count(*) FROM audit_log");
             ResultSet rs = ps.executeQuery()) {
            rs.next();
            before = rs.getLong(1);
        }
        RepositoryAuditSink sink = new RepositoryAuditSink(() -> iamUnit);
        sink.record(new AuditEvent(AuditEventType.LOGIN_SUCCESS, now(), "none", "u-1", null, AuditOutcome.SUCCESS,
                "amr_pwd_otp_mfa"));
        ExecutorService pool = Executors.newFixedThreadPool(4);
        List<Future<?>> writes = new ArrayList<>();
        for (int w = 0; w < 4; w++) {
            writes.add(pool.submit(() -> {
                for (int i = 0; i < 10; i++) {
                    sink.record(new AuditEvent(AuditEventType.LOGIN_FAILURE, now(), "none", "anonymous", null,
                            AuditOutcome.FAILURE, "bad_credentials"));
                }
            }));
        }
        for (Future<?> f : writes) {
            f.get();
        }
        pool.shutdown();
        try (Connection c = db.admin();
             PreparedStatement ps = c.prepareStatement("SELECT seq, ts_ms, type, actor, resource, result, corr, digest, "
                     + "prev_hash, entry_hash FROM audit_log ORDER BY seq");
             ResultSet rs = ps.executeQuery()) {
            byte[] prev = AuditChainFormat.GENESIS;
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
        }
        RepositoryAuditSink noRights = new RepositoryAuditSink(() -> revocationUnitWithAudit(db.user("api")));
        assertThrows(IllegalStateException.class, () -> noRights.record(new AuditEvent(AuditEventType.LOGIN_SUCCESS,
                now(), "none", "u-1", null, AuditOutcome.SUCCESS, "x")), "écriture refusée : exception, jamais silence");
    }

    /** Fabrique de l'unité iam (entité d'audit comprise) sur le compte d'api, qui n'a aucun droit sur audit_log. */
    private static EntityManagerFactory revocationUnitWithAudit(String user) {
        return IamPersistence.open(db.jdbcUrl(), user, db.password(), Map.of());
    }
}
