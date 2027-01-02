package tn.medimagetrust.iam.cli;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.IamComponents;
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
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.InMemoryIamStore;
import tn.medimagetrust.iam.testsupport.InMemoryThrottleStore;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.net.URI;
import java.nio.CharBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Migration du magasin de clés d'iam ({@link MigrateKeyStore}, lancée par {@code scripts/wildfly/iam-migrate-keys.sh}
 * à l'installation et à chaque déploiement, avant le test de fumée) : un magasin « ancien format » (clé de signature
 * et clé du TOTP seulement, tel que créé avant iam sans état) rend iam indisponible ; après la migration, iam émet un
 * code et des jetons ; une seconde exécution ne change rien.
 */
@Tag("SEC02")
@DisplayName("Migration du magasin de clés : idempotente, auditée, sans toucher à la clé de signature")
class MigrateKeyStoreTest {

    private static final String CLIENT = "pwa";
    private static final String REDIRECT = "https://www.medimage.test/connexion/retour";
    private static final String ORIGIN = "https://www.medimage.test";

    @Test
    @DisplayName("Magasin ancien format : iam répond 503 ; migration (clé symétrique et clé HMAC, deux événements "
            + "KEY_ROTATION) ; iam répond 303 puis 200 ; seconde exécution : aucun changement")
    void oldFormatThenIdempotent(@TempDir Path dir) throws Exception {
        String password = password();
        Path ks = oldFormatStore(dir, password);
        TestSupport.MutableClock clock = new TestSupport.MutableClock(Instant.now().truncatedTo(ChronoUnit.SECONDS));
        String signatureBefore = signature(ks, password);
        byte[] totpBefore = provider(ks, password, clock).totpKey().getEncoded();
        assertEquals(Set.of(MigrateKeyStore.Missing.LOCAL, MigrateKeyStore.Missing.THROTTLE),
                MigrateKeyStore.missing(ks, password.toCharArray()));

        Iam iam = new Iam(provider(ks, password, clock), clock);
        Account account = iam.account();
        assertEquals(503, iam.authorize(account, verifier()).getStatus(), "ancien format : iam indisponible");
        clock.advance(Duration.ofSeconds(30)); // pas TOTP suivant

        TestSupport.RecordingAuditSink audit = new TestSupport.RecordingAuditSink();
        List<String> added = MigrateKeyStore.migrate(ks, password.toCharArray(), audit, clock, new SecureRandom());
        assertEquals(List.of("mit-local-" + clock.instant().getEpochSecond(),
                KeyStoreSigningKeyProvider.THROTTLE_ALIAS), added);
        assertEquals(2, audit.events.size(), "un événement par clé ajoutée");
        for (int i = 0; i < 2; i++) {
            AuditEvent e = audit.events.get(i);
            assertEquals(AuditEventType.KEY_ROTATION, e.type());
            assertEquals(AccountAdmin.actor(), e.actor(), "SEC01 : la personne qui lance l'outil");
            assertEquals(added.get(i), e.resource());
            assertEquals(MigrateKeyStore.REASON, e.reason());
        }
        assertEquals(signatureBefore, signature(ks, password), "clé de signature inchangée (alias et clé publique)");
        KeyStoreSigningKeyProvider migrated = provider(ks, password, clock);
        assertArrayEquals(totpBefore, migrated.totpKey().getEncoded(), "clé du TOTP inchangée");
        assertEquals(32, migrated.throttleKey().getEncoded().length);
        assertEquals(32, migrated.currentLocal(clock.instant()).key().length, "clé symétrique active tout de suite");
        assertTrue(MigrateKeyStore.missing(ks, password.toCharArray()).isEmpty());

        iam = new Iam(migrated, clock, iam);
        String v = verifier();
        Response authorized = iam.authorize(account, v);
        assertEquals(303, authorized.getStatus(), "code émis après migration");
        Response tokens = iam.exchange(code(authorized), v);
        assertEquals(200, tokens.getStatus(), "jetons émis après migration : " + tokens.getEntity());

        byte[] bytes = Files.readAllBytes(ks);
        FileTime modified = Files.getLastModifiedTime(ks);
        assertEquals(List.of(), MigrateKeyStore.migrate(ks, password.toCharArray(), audit, clock, new SecureRandom()),
                "seconde exécution : rien à faire");
        assertArrayEquals(sha256(bytes), sha256(Files.readAllBytes(ks)), "fichier identique");
        assertEquals(modified, Files.getLastModifiedTime(ks), "fichier non réécrit");
        assertEquals(2, audit.events.size(), "aucun nouvel événement");
        assertEquals(List.of(ks), files(dir), "aucune copie temporaire");
    }

    @Test
    @DisplayName("Audit impossible : exception, magasin inchangé octet pour octet, aucune copie restante")
    void auditFailureLeavesStoreUnchanged(@TempDir Path dir) throws Exception {
        String password = password();
        Path ks = oldFormatStore(dir, password);
        byte[] before = Files.readAllBytes(ks);
        TestSupport.RecordingAuditSink audit = new TestSupport.RecordingAuditSink();
        audit.fail = true;
        TestSupport.MutableClock clock = new TestSupport.MutableClock(Instant.now());
        assertThrows(RuntimeException.class,
                () -> MigrateKeyStore.migrate(ks, password.toCharArray(), audit, clock, new SecureRandom()));
        assertArrayEquals(before, Files.readAllBytes(ks));
        assertEquals(List.of(ks), files(dir));
        assertThrows(IllegalStateException.class,
                () -> MigrateKeyStore.migrate(ks, ("x" + password).toCharArray(), new TestSupport.RecordingAuditSink(),
                        clock, new SecureRandom()), "mot de passe faux : refus");
        assertArrayEquals(before, Files.readAllBytes(ks));
    }

    @Test
    @DisplayName("Clé symétrique déjà présente, clé HMAC absente : seule la clé HMAC est ajoutée (un événement)")
    void onlyMissingKeysAdded(@TempDir Path dir) throws Exception {
        String password = password();
        Path ks = oldFormatStore(dir, password);
        long activation = Instant.now().minus(Duration.ofHours(1)).getEpochSecond();
        keytool(password, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "mit-local-" + activation,
                "-storetype", "PKCS12", "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
        TestSupport.RecordingAuditSink audit = new TestSupport.RecordingAuditSink();
        List<String> added = MigrateKeyStore.migrate(ks, password.toCharArray(), audit,
                new TestSupport.MutableClock(Instant.now()), new SecureRandom());
        assertEquals(List.of(KeyStoreSigningKeyProvider.THROTTLE_ALIAS), added);
        assertEquals(1, audit.events.size());
        assertEquals(1, aliases(ks, password).stream().filter(a -> a.startsWith("mit-local-")).count(),
                "clé symétrique existante gardée, aucune autre ajoutée");
    }

    @Test
    @DisplayName("Options : trois exactement ; inconnue ou répétée : refus")
    void options() {
        assertEquals("u", MigrateKeyStore.options(new String[] {"--jdbc-url", "u", "--db-user", "d", "--keystore",
                "k"}).get("--jdbc-url"));
        assertThrows(IllegalArgumentException.class, () -> MigrateKeyStore.options(new String[] {"--keystore", "k"}));
        assertThrows(IllegalArgumentException.class, () -> MigrateKeyStore.options(new String[] {"--jdbc-url", "u",
                "--jdbc-url", "u", "--keystore", "k"}));
        assertThrows(IllegalArgumentException.class, () -> MigrateKeyStore.options(new String[] {"--jdbc-url", "u",
                "--db-user", "d", "--autre", "k"}));
    }

    // ----------------------------------------------------------------- iam assemblé sur le magasin PKCS#12

    /** iam sur un {@link KeyStoreSigningKeyProvider} ; compteurs en mémoire, clés de ligne en HMAC comme en base. */
    private static final class Iam {
        final OAuthResource oauth;
        final InMemoryIamStore store;
        final UUID tenant;
        final TotpSecretCipher cipher;
        final PasswordHasher hasher;
        final TestSupport.MutableClock clock;
        Account account;
        char[] accountPassword;
        byte[] totpSecret;

        Iam(KeyStoreSigningKeyProvider keys, TestSupport.MutableClock clock) {
            this(keys, clock, null);
        }

        Iam(KeyStoreSigningKeyProvider keys, TestSupport.MutableClock clock, Iam previous) {
            this.clock = clock;
            SecureRandom random = new SecureRandom();
            this.store = previous != null ? previous.store : new InMemoryIamStore();
            this.tenant = previous != null ? previous.tenant : IamFixture.newTenant(store, "hopital-h1");
            this.hasher = new PasswordHasher(new PasswordHasher.Params(1024, 1, 1), random);
            this.cipher = new TotpSecretCipher(keys::totpKey, random);
            Map<String, String> props = Map.of(OAuthSettings.ISSUER, "https://iam.medimage.test",
                    OAuthSettings.COOKIE_DOMAIN, "medimage.test", OAuthSettings.CLIENT_ID, CLIENT,
                    OAuthSettings.REDIRECT_URIS, REDIRECT, OAuthSettings.ALLOWED_ORIGINS, ORIGIN);
            OAuthSettings settings = OAuthSettings.load(props::get).orElseThrow();
            TestSupport.RecordingAuditSink audit = new TestSupport.RecordingAuditSink();
            TestSupport.InMemoryRevocationList revocations = new TestSupport.InMemoryRevocationList();
            IamComponents components = IamComponents.of(IamComponents.assemble(new IamComponents.Dependencies(
                    settings, store, new KeyedThrottle(keys), keys,
                    new PasetoGrantTokens(keys, CLIENT, clock, random), revocations, revocations, hasher,
                    () -> Optional.<AuditSink>of(audit), clock, random)));
            this.oauth = new OAuthResource(components, clock);
            if (previous != null) {
                account = previous.account;
                accountPassword = previous.accountPassword;
                totpSecret = previous.totpSecret;
            }
        }

        /** Compte créé avant la migration (secret TOTP chiffré par la clé du TOTP, inchangée ensuite). */
        Account account() {
            SecureRandom random = new SecureRandom();
            UUID id = UUID.randomUUID();
            byte[] b = new byte[18];
            random.nextBytes(b);
            accountPassword = Base64Url.encode(b).toCharArray();
            totpSecret = Totp.newSecret(random);
            account = new Account(tenant, id, "medecin-migration", hasher.hash(PasswordPolicy.hashInput(
                    CharBuffer.wrap(accountPassword))), cipher.seal(id, totpSecret), true, null, 0,
                    List.of(Roles.CLINICIEN), "H1", ThrottlePolicy.State.CLEAR);
            store.createAccount(account);
            return account;
        }

        Response authorize(Account a, String verifier) {
            MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id", CLIENT,
                    "redirect_uri", REDIRECT, "state", "etat-" + UUID.randomUUID(), "code_challenge",
                    Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant",
                    a.tenant().toString(), "username", a.login(),
                    "password", new String(accountPassword), "totp",
                    Totp.code(totpSecret, Totp.step(clock.instant())));
            return oauth.authorize(form, TestSupport.connection("198.51.100.20"));
        }

        Response exchange(String code, String verifier) {
            return oauth.token(TestSupport.form("grant_type", "authorization_code", "client_id", CLIENT, "code", code,
                    "redirect_uri", REDIRECT, "code_verifier", verifier), TestSupport.headers());
        }
    }

    /** Compteurs en mémoire dont la clé de ligne est le HMAC de la base : clé HMAC absente → exception (503). */
    private static final class KeyedThrottle implements ThrottleStore {
        private final KeyStoreSigningKeyProvider keys;
        private final InMemoryThrottleStore delegate = new InMemoryThrottleStore();

        KeyedThrottle(KeyStoreSigningKeyProvider keys) {
            this.keys = keys;
        }

        private String key(Scope scope, String value) {
            return HexFormat.of().formatHex(RepositoryThrottleStore.keyHash(keys.throttleKey(), scope, value));
        }

        @Override
        public Optional<Duration> waitRemaining(Scope scope, String key, Instant now) {
            return delegate.waitRemaining(scope, key(scope, key), now);
        }

        @Override
        public void failure(Scope scope, String key, Instant now) {
            delegate.failure(scope, key(scope, key), now);
        }

        @Override
        public boolean takeAttempt(Scope scope, String key, Instant now) {
            return delegate.takeAttempt(scope, key(scope, key), now);
        }

        @Override
        public void success(Scope scope, String key) {
            delegate.success(scope, key(scope, key));
        }

        @Override
        public String pseudonym(Scope scope, String value) {
            return key(scope, value).substring(0, 16);
        }

        @Override
        public boolean refused(Refusal refusal, Instant now) {
            return delegate.refused(refusal, now);
        }

        @Override
        public void succeeded(java.util.UUID tenant, String login, String account, String origin, Instant now) {
            delegate.succeeded(tenant, login, account, origin, now);
        }
    }

    // ----------------------------------------------------------------- outils

    /** Magasin tel que le créait {@code iam-rotate-key.sh --init} avant iam sans état. */
    private static Path oldFormatStore(Path dir, String password) throws Exception {
        Path ks = dir.resolve("iam-keys.p12");
        long activation = Instant.now().minus(Duration.ofDays(1)).getEpochSecond();
        keytool(password, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias",
                KeyStoreSigningKeyProvider.TOTP_ALIAS, "-storetype", "PKCS12", "-keystore", ks.toString(),
                "-storepass:env", "KS_PASS");
        keytool(password, "-genkeypair", "-keyalg", "Ed25519", "-alias", "mit-sign-" + activation, "-dname",
                "CN=medimage-iam", "-validity", "30", "-storetype", "PKCS12", "-keystore", ks.toString(),
                "-storepass:env", "KS_PASS");
        return ks;
    }

    private static KeyStoreSigningKeyProvider provider(Path ks, String password, TestSupport.MutableClock clock) {
        return new KeyStoreSigningKeyProvider(Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get,
                Map.of(KeyStoreSigningKeyProvider.PASSWORD_ENV, password)::get, clock);
    }

    private static String signature(Path ks, String password) throws Exception {
        KeyStore store = load(ks, password);
        StringBuilder sb = new StringBuilder();
        for (String alias : new TreeSet<>(Collections.list(store.aliases()))) {
            if (alias.startsWith("mit-sign-")) {
                sb.append(alias).append('=').append(HexFormat.of().formatHex(
                        store.getCertificate(alias).getPublicKey().getEncoded())).append(';');
            }
        }
        assertTrue(sb.length() > 0);
        return sb.toString();
    }

    private static List<String> aliases(Path ks, String password) throws Exception {
        return Collections.list(load(ks, password).aliases());
    }

    private static KeyStore load(Path ks, String password) throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(ks)) {
            store.load(in, password.toCharArray());
        }
        return store;
    }

    private static List<Path> files(Path dir) throws Exception {
        try (Stream<Path> s = Files.list(dir)) {
            return s.toList();
        }
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static String password() {
        byte[] r = new byte[24];
        new SecureRandom().nextBytes(r);
        return Base64Url.encode(r); // tiré à l'exécution, jamais écrit dans le dépôt
    }

    private static String verifier() {
        byte[] r = new byte[32];
        new SecureRandom().nextBytes(r);
        return Base64Url.encode(r);
    }

    private static String code(Response r) {
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(URI.create(r.getHeaderString("Location"))
                .getRawQuery());
        assertTrue(m.find());
        return m.group(1);
    }

    private static void keytool(String password, String... args) throws Exception {
        Path bin = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool");
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.toString());
        cmd.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(true);
        pb.environment().put("KS_PASS", password);
        Process proc = pb.start();
        proc.getInputStream().readAllBytes();
        assertTrue(proc.waitFor(60, TimeUnit.SECONDS) && proc.exitValue() == 0, "keytool " + args[0]);
    }
}
