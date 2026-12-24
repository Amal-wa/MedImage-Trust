package tn.medimagetrust.iam.it;

import jakarta.persistence.EntityManagerFactory;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.AuthenticationFilter;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.security.RepositoryTokenRevocationList;
import tn.medimagetrust.common.security.SecurityConfiguration;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.oauth.PasetoGrantTokens;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.rest.OAuthResource;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.net.URI;
import java.nio.CharBuffer;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Interchangeabilité de deux instances d'iam sur PostgreSQL 18 : deux assemblages complets et indépendants
 * ({@link IamComponents#assemble}), chacun avec <b>sa</b> fabrique de persistance (connexions distinctes), ses dépôts,
 * sa liste de révocation, ses compteurs, son audit, et son propre lecteur du <b>même</b> magasin PKCS#12 (créé par
 * keytool, comme en production). Rien n'est partagé en mémoire : seuls la base et le fichier de clés le sont. Groupe
 * {@code postgres}.
 */
@Tag("postgres")
@DisplayName("PostgreSQL 18 : deux instances d'iam indépendantes (même base, même magasin de clés) interchangeables")
class PostgresInterchangeabilityTest {

    private static final String REDIRECT = "https://www.medimage.test/callback";
    private static final Pattern ACCESS = Pattern.compile("\"access_token\":\"([^\"]+)\"");

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory unitA;
    private static EntityManagerFactory unitB;
    private static EntityManagerFactory adminUnit;
    private static EntityManagerFactory apiUnit;
    private static Instance a;
    private static Instance b;
    private static RepositoryIamStore admin;
    /** Tenant des comptes : le tenant par défaut créé par la migration. */
    private static UUID tenant;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final PasswordHasher.Params PARAMS = new PasswordHasher.Params(1024, 1, 1);

    /** Une instance d'iam : tous ses objets lui sont propres. */
    private record Instance(IamComponents components, OAuthResource oauth, KeyStoreSigningKeyProvider keys,
                            TotpSecretCipher cipher, PasswordHasher hasher) {
    }

    @BeforeAll
    static void open(@TempDir Path dir) throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        Map<String, String> pool = Map.of("hibernate.connection.pool_size", "4");
        unitA = IamPersistence.open(db.jdbcUrl(), db.user("iam"), db.password(), pool);
        unitB = IamPersistence.open(db.jdbcUrl(), db.user("iam"), db.password(), pool);
        adminUnit = IamPersistence.open(db.jdbcUrl(), db.user("admin"), db.password(), pool);
        apiUnit = IamPersistence.open("revocation", IamPersistence.REVOCATION_ENTITIES, db.jdbcUrl(), db.user("api"),
                db.password(), pool);
        admin = new RepositoryIamStore(() -> adminUnit);
        tenant = db.defaultTenant();

        byte[] r = new byte[24];
        RANDOM.nextBytes(r);
        String password = Base64Url.encode(r); // tiré à l'exécution, jamais écrit dans le dépôt
        Path ks = dir.resolve("iam-keys.p12");
        long activation = Instant.now().minus(Duration.ofDays(1)).getEpochSecond();
        Map<String, String> env = Map.of("KS_PASS", password);
        keytool(env, "-genkeypair", "-keyalg", "Ed25519", "-alias", "mit-sign-" + activation, "-dname", "CN=iam-it",
                "-validity", "30", "-storetype", "PKCS12", "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
        for (String alias : new String[] {KeyStoreSigningKeyProvider.TOTP_ALIAS, "mit-local-" + activation}) {
            keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", alias, "-storetype", "PKCS12",
                    "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
        }
        keytool(env, "-genseckey", "-keyalg", "HmacSHA256", "-keysize", "256", "-alias",
                KeyStoreSigningKeyProvider.THROTTLE_ALIAS, "-storetype", "PKCS12", "-keystore", ks.toString(),
                "-storepass:env", "KS_PASS");
        a = instance(unitA, ks, password);
        b = instance(unitB, ks, password);
    }

    private static Instance instance(EntityManagerFactory unit, Path ks, String password) {
        Clock clock = Clock.systemUTC();
        SecureRandom random = new SecureRandom();
        KeyStoreSigningKeyProvider keys = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get,
                Map.of(KeyStoreSigningKeyProvider.PASSWORD_ENV, password)::get, clock);
        RepositoryTokenRevocationList revocations = new RepositoryTokenRevocationList(() -> unit);
        RepositoryAuditSink audit = new RepositoryAuditSink(() -> unit);
        Supplier<Optional<AuditSink>> auditSupplier = () -> Optional.of(audit);
        Map<String, String> props = Map.of(OAuthSettings.ISSUER, "https://iam.medimage.test",
                OAuthSettings.COOKIE_DOMAIN, "medimage.test", OAuthSettings.CLIENT_ID, "pwa",
                OAuthSettings.REDIRECT_URIS, REDIRECT, OAuthSettings.ALLOWED_ORIGINS, "https://www.medimage.test");
        OAuthSettings settings = OAuthSettings.load(props::get).orElseThrow();
        PasswordHasher hasher = new PasswordHasher(PARAMS, random);
        IamComponents components = IamComponents.of(IamComponents.assemble(new IamComponents.Dependencies(settings,
                new RepositoryIamStore(() -> unit), new RepositoryThrottleStore(() -> unit, keys::throttleKey), keys,
                new PasetoGrantTokens(keys, settings.clientId(), clock, random), revocations, revocations, hasher,
                auditSupplier, clock, random)));
        return new Instance(components, new OAuthResource(components, clock), keys,
                new TotpSecretCipher(keys::totpKey, random), hasher);
    }

    private static void keytool(Map<String, String> env, String... args) throws Exception {
        Path bin = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool");
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.toString());
        cmd.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        pb.environment().putAll(env);
        Process proc = pb.start();
        proc.getInputStream().readAllBytes();
        assertTrue(proc.waitFor(60, TimeUnit.SECONDS) && proc.exitValue() == 0, "keytool " + args[0]);
    }

    @BeforeEach
    void requireDatabase() {
        org.junit.jupiter.api.Assumptions.assumeTrue(unavailable == null, unavailable);
    }

    @AfterAll
    static void close() throws Exception {
        for (EntityManagerFactory emf : new EntityManagerFactory[] {unitA, unitB, adminUnit, apiUnit}) {
            if (emf != null) {
                emf.close();
            }
        }
        if (db != null) {
            db.close();
        }
    }

    // ----------------------------------------------------------------- comptes et requêtes

    private record Created(String login, char[] password, byte[] secret) {
        String passwordText() {
            return new String(password);
        }
    }

    /** Compte créé par l'outil d'administration (rôle iam_admin), secret TOTP scellé par la clé du magasin commun. */
    private static Created account() {
        UUID id = UUID.randomUUID();
        String login = "it-x-" + id.toString().substring(0, 8);
        char[] password = UUID.randomUUID().toString().toCharArray();
        byte[] secret = Totp.newSecret(RANDOM);
        String phc = a.hasher().hash(PasswordPolicy.hashInput(CharBuffer.wrap(password)));
        admin.createAccount(new Account(tenant, id, login, phc, a.cipher().seal(id, secret), false, null, 0,
                List.of("clinicien"), "H1", ThrottlePolicy.State.CLEAR));
        return new Created(login, password, secret);
    }

    private static String verifier() {
        byte[] v = new byte[32];
        RANDOM.nextBytes(v);
        return Base64Url.encode(v);
    }

    private static MultivaluedMap<String, String> authorizeForm(String login, String password, String totp,
                                                               String verifier) {
        return TestSupport.form("response_type", "code", "client_id", "pwa", "redirect_uri", REDIRECT, "state",
                "etat-" + UUID.randomUUID(), "code_challenge", Pkce.challengeOf(verifier), "code_challenge_method",
                "S256", "tenant", tenant.toString(), "username", login, "password", password, "totp", totp);
    }

    private static String code(Instance i, Created c, String verifier, String ip) {
        Response r = i.oauth().authorize(authorizeForm(c.login(), c.passwordText(),
                Totp.code(c.secret(), Totp.step(Instant.now())), verifier), TestSupport.connection(ip));
        assertEquals(303, r.getStatus(), String.valueOf(r.getEntity()));
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(URI.create(r.getHeaderString("Location"))
                .getRawQuery());
        assertTrue(m.find());
        return m.group(1);
    }

    private static Response exchange(Instance i, String code, String verifier) {
        return i.oauth().token(TestSupport.form("grant_type", "authorization_code", "client_id", "pwa", "code", code,
                "redirect_uri", REDIRECT, "code_verifier", verifier), TestSupport.headers());
    }

    private static Response refresh(Instance i, String refreshToken) {
        return i.oauth().token(TestSupport.form("grant_type", "refresh_token", "client_id", "pwa"),
                TestSupport.headers("Cookie", "__Host-mit-refresh=" + refreshToken, "Origin",
                        "https://www.medimage.test"));
    }

    private static String access(Response r) {
        assertEquals(200, r.getStatus(), String.valueOf(r.getEntity()));
        Matcher m = ACCESS.matcher((String) r.getEntity());
        assertTrue(m.find());
        return m.group(1);
    }

    private static String cookie(Response r, String name) {
        return r.getCookies().get(name).getValue();
    }

    /** {@code GET /whoami} vu par api : clés publiques lues par l'instance A, liste lue en lecture seule. */
    private static int whoami(String token, String fingerprint) {
        Clock clock = Clock.systemUTC();
        AuthenticationFilter filter = new AuthenticationFilter(SecurityConfiguration.of("https://iam.medimage.test",
                "medimage-api", pid -> a.keys().find(pid, clock.instant())),
                () -> Optional.of(new RepositoryTokenRevocationList(() -> apiUnit)),
                () -> Optional.of(new RepositoryAuditSink(() -> unitA)), clock);
        IamFixture.ApiRequest r = new IamFixture.ApiRequest(token, fingerprint);
        filter.filter(r.context());
        return r.whoamiStatus();
    }

    private static String ip() {
        return "198.51.100." + (1 + RANDOM.nextInt(250));
    }

    // ----------------------------------------------------------------- preuves

    @Test
    @DisplayName("Deux assemblages distincts : services, unités de persistance et lecteurs de clés différents")
    void independentInstances() {
        assertNotSame(a.components(), b.components());
        assertNotSame(a.keys(), b.keys());
        assertNotSame(unitA, unitB);
        assertEquals(a.keys().currentLocal(Instant.now()).localKeyId(), b.keys().currentLocal(Instant.now())
                .localKeyId(), "même magasin : même clé symétrique");
    }

    @Test
    @DisplayName("Code émis par A, échangé sur B ; rafraîchissement émis par B, utilisé sur A ; rejeu sur A du jeton "
            + "déjà utilisé : détecté, famille révoquée, jeton d'accès refusé par api")
    void codeRefreshAndReplay() {
        Created c = account();
        String v = verifier();
        Response tokens = exchange(b, code(a, c, v, ip()), v);
        String access1 = access(tokens);
        assertEquals(200, whoami(access1, cookie(tokens, FingerprintCookie.NAME)), "jeton émis par B, vu par api");
        String r1 = cookie(tokens, "__Host-mit-refresh");

        Response rotated = refresh(a, r1);
        String access2 = access(rotated);
        String fgp2 = cookie(rotated, FingerprintCookie.NAME);
        assertEquals(200, whoami(access2, fgp2));

        assertEquals("{\"error\":\"invalid_grant\"}", refresh(b, r1).getEntity(), "réutilisation sur B détectée");
        assertEquals(401, whoami(access2, fgp2), "famille révoquée par B : jeton d'accès refusé");
        assertEquals(400, refresh(a, cookie(rotated, "__Host-mit-refresh")).getStatus(),
                "jeton le plus récent refusé sur A");
    }

    @Test
    @DisplayName("Jeton émis par A, compte désactivé par B, requête suivante vers api refusée ; le cookie représenté n'est pas "
            + "noté comme une réutilisation")
    void disabledAccountIsRefusedAtOnce() throws Exception {
        Created c = account();
        String v = verifier();
        Response first = exchange(a, code(a, c, v, ip()), v);
        Response tokens = refresh(b, cookie(first, "__Host-mit-refresh"));
        String access = access(tokens);
        String fgp = cookie(tokens, FingerprintCookie.NAME);
        assertEquals(200, whoami(access, fgp));

        RepositoryIamStore onB = new RepositoryIamStore(() -> unitB);
        UUID id = onB.findAccountByLogin(tenant, c.login()).orElseThrow().id();
        assertTrue(onB.setDisabled(tenant, id, true, Instant.now()));
        assertEquals(401, whoami(access, fgp), "refusé tout de suite, bien avant l'expiration du jeton");
        for (Instance i : List.of(a, b, a)) {
            assertEquals(400, refresh(i, cookie(tokens, "__Host-mit-refresh")).getStatus());
        }
        assertEquals(0, reuses(id), "compte désactivé, pas un vol de cookie");

        assertTrue(onB.setDisabled(tenant, id, false, Instant.now()));
        assertEquals(401, whoami(access, fgp), "réactivé : l'ancienne session reste fermée");
        assertEquals(400, refresh(a, cookie(first, "__Host-mit-refresh")).getStatus());
        assertTrue(reuses(id) > 0, "cookie déjà échangé : vraie réutilisation, toujours notée");
    }

    /** Réutilisations de jeton notées au journal d'audit pour ce compte. */
    private static long reuses(UUID account) throws Exception {
        try (java.sql.Connection c = db.admin(); java.sql.PreparedStatement ps = c.prepareStatement(
                "SELECT count(*) FROM audit_log WHERE actor = ? AND resource ILIKE '%:refresh_reuse'")) {
            ps.setString(1, account.toString());
            try (java.sql.ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getLong(1);
            }
        }
    }

    @Test
    @DisplayName("Code échangé sur B, rejoué sur A : rejeu détecté par A, famille révoquée")
    void codeReplayDetectedByOtherInstance() {
        Created c = account();
        String v = verifier();
        String code = code(b, c, v, ip());
        Response first = exchange(b, code, v);
        String access = access(first);
        String fgp = cookie(first, FingerprintCookie.NAME);
        assertEquals("{\"error\":\"invalid_grant\"}", exchange(a, code, v).getEntity());
        assertEquals(401, whoami(access, fgp), "famille révoquée par A");
    }

    @Test
    @DisplayName("Compteurs partagés : 5 échecs depuis une adresse, alternés A/B → ralentissement sur l'une et l'autre")
    void sharedThrottle() {
        String ip = "203.0.113." + (1 + RANDOM.nextInt(250));
        for (int i = 0; i < 5; i++) {
            Instance inst = i % 2 == 0 ? a : b;
            Response r = inst.oauth().authorize(authorizeForm("inconnu-" + i, "mauvais-" + UUID.randomUUID(),
                    "000000", verifier()), TestSupport.connection(ip));
            assertEquals("access_denied", TestSupport.authorizeError(r, REDIRECT));
        }
        for (Instance inst : new Instance[] {a, b}) {
            Response r = inst.oauth().authorize(authorizeForm("inconnu-x", "mauvais", "000000", verifier()),
                    TestSupport.connection(ip));
            assertEquals("temporarily_unavailable", TestSupport.authorizeError(r, REDIRECT),
                    "compteur par adresse partagé");
            assertNotNull(r.getHeaderString("Retry-After"), "délai du ralentissement");
        }
    }
}
