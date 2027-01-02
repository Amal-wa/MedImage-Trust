package tn.medimagetrust.iam.keys;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.common.token.JwkSet;
import tn.medimagetrust.common.token.Paserk;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.oauth.PasetoGrantTokens;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.rest.OAuthResource;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.InMemoryThrottleStore;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.CharBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("Clés de signature : publication avant activation, retrait après 10 min, magasin PKCS#12")
class KeysTest {

    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");

    @Test
    @DisplayName("Rotation : nouvelle clé publiée d'abord, active à son heure ; l'ancienne publiée 10 min encore")
    void schedule() {
        TestSigningKeyProvider p = new TestSigningKeyProvider(T0.minus(Duration.ofDays(30)));
        PublicKey first = p.published(T0).get(0);
        PublicKey second = p.addKey(T0.plus(KeySchedule.PUBLICATION_LEAD));
        assertEquals(List.of(first, second), p.published(T0), "nouvelle clé annoncée avant son activation");
        assertEquals(Paserk.k4Pid(first), p.current(T0).paserkId(), "l'ancienne signe encore");
        Instant activation = T0.plus(KeySchedule.PUBLICATION_LEAD);
        assertEquals(Paserk.k4Pid(second), p.current(activation).paserkId());
        assertEquals(Duration.ofMinutes(10), KeySchedule.GRACE, "durée de vie maximale d'un jeton + 5 min");
        assertTrue(p.published(activation.plus(KeySchedule.GRACE).minusSeconds(1)).contains(first));
        assertFalse(p.published(activation.plus(KeySchedule.GRACE)).contains(first), "ancienne clé retirée");
        assertTrue(p.find(Paserk.k4Pid(first), activation.plus(KeySchedule.GRACE)).isEmpty());
    }

    @Test
    @DisplayName("jwks.json : uniquement des clés publiques (aucun champ d), kid = k4.pid")
    void jwksHasNoPrivatePart() {
        TestSigningKeyProvider p = new TestSigningKeyProvider(T0.minusSeconds(60));
        String json = JwkSet.of(p.published(T0)).toJson();
        assertFalse(json.contains("\"d\""), json);
        assertTrue(json.contains(p.current(T0).paserkId()));
    }

    @Test
    @DisplayName("Alias : mit-sign-<secondes Unix> ; tout autre alias n'est pas une clé de signature")
    void alias() {
        assertEquals(Instant.ofEpochSecond(1_796_000_000L), KeySchedule.activation("mit-sign-1796000000").orElseThrow());
        assertTrue(KeySchedule.activation("mit-totp-aes").isEmpty());
        assertTrue(KeySchedule.activation("mit-sign-17").isEmpty());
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

    @Test
    @DisplayName("Magasin PKCS#12 créé par keytool (Ed25519 + AES-256) : lu par la JCA ; mot de passe ou chemin absent : refus")
    void keyStore(@TempDir Path dir) throws Exception {
        byte[] r = new byte[24];
        new SecureRandom().nextBytes(r);
        String password = Base64Url.encode(r); // tiré à l'exécution, jamais écrit dans le dépôt
        Map<String, String> env = Map.of("KS_PASS", password);
        Path ks = dir.resolve("iam-keys.p12");
        long activation = T0.minus(Duration.ofDays(1)).getEpochSecond();
        keytool(env, "-genkeypair", "-keyalg", "Ed25519", "-alias", "mit-sign-" + activation, "-dname", "CN=iam-test",
                "-validity", "30", "-storetype", "PKCS12", "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
        keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", KeyStoreSigningKeyProvider.TOTP_ALIAS,
                "-storetype", "PKCS12", "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
        assertTrue(Files.size(ks) > 0);

        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
        KeyStoreSigningKeyProvider provider = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get, env(password)::get, clock);
        assertEquals(1, provider.published(T0).size());
        assertTrue(provider.current(T0).paserkId().startsWith("k4.pid."));
        assertEquals(32, provider.totpKey().getEncoded().length);
        assertFalse(provider.current(T0).toString().contains("Ed25519"), "clé privée jamais imprimée");

        KeyStoreSigningKeyProvider noPassword = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get, k -> null, clock);
        assertThrows(IllegalStateException.class, () -> noPassword.current(T0));
        KeyStoreSigningKeyProvider wrongPassword = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get, env("x" + password)::get, clock);
        assertThrows(IllegalStateException.class, () -> wrongPassword.current(T0));
        KeyStoreSigningKeyProvider noPath = new KeyStoreSigningKeyProvider(k -> null, env(password)::get, clock);
        assertThrows(IllegalStateException.class, () -> noPath.published(T0));
        KeyStoreSigningKeyProvider beforeActivation = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get, env(password)::get,
                Clock.fixed(Instant.ofEpochSecond(activation - 1), ZoneOffset.UTC));
        assertThrows(IllegalStateException.class,
                () -> beforeActivation.current(Instant.ofEpochSecond(activation - 1)), "aucune clé active encore");
    }

    @Test
    @DisplayName("Clés symétriques des codes et jetons de rafraîchissement : mit-local-<activation> (AES 256 bits, "
            + "keytool) ; identifiant k4.lid ; magasin sans clé symétrique : refus (échec fermé)")
    void localKeys(@TempDir Path dir) throws Exception {
        byte[] r = new byte[24];
        new SecureRandom().nextBytes(r);
        String password = Base64Url.encode(r);
        Map<String, String> env = Map.of("KS_PASS", password);
        long activation = T0.minus(Duration.ofDays(1)).getEpochSecond();
        Path without = dir.resolve("sans-cle-locale.p12");
        Path with = dir.resolve("iam-keys.p12");
        for (Path ks : new Path[] {without, with}) {
            keytool(env, "-genkeypair", "-keyalg", "Ed25519", "-alias", "mit-sign-" + activation, "-dname",
                    "CN=iam-test", "-validity", "30", "-storetype", "PKCS12", "-keystore", ks.toString(),
                    "-storepass:env", "KS_PASS");
            keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias",
                    KeyStoreSigningKeyProvider.TOTP_ALIAS, "-storetype", "PKCS12", "-keystore", ks.toString(),
                    "-storepass:env", "KS_PASS");
        }
        keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "mit-local-" + activation,
                "-storetype", "PKCS12", "-keystore", with.toString(), "-storepass:env", "KS_PASS");
        long next = T0.plus(Duration.ofHours(1)).getEpochSecond();
        keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "mit-local-" + next,
                "-storetype", "PKCS12", "-keystore", with.toString(), "-storepass:env", "KS_PASS");

        Clock clock = Clock.fixed(T0, ZoneOffset.UTC);
        KeyStoreSigningKeyProvider p = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, with.toString())::get, env(password)::get, clock);
        LocalKeyProvider.LocalKey current = p.currentLocal(T0);
        assertEquals(32, current.key().length);
        assertTrue(current.localKeyId().startsWith("k4.lid."));
        assertEquals(Paserk.k4Lid(current.key()), current.localKeyId());
        assertFalse(current.toString().contains(Base64Url.encode(current.key())), "clé jamais imprimée");
        assertEquals(current, p.findLocal(current.localKeyId(), T0).orElseThrow());
        LocalKeyProvider.LocalKey future = p.currentLocal(Instant.ofEpochSecond(next));
        assertFalse(current.localKeyId().equals(future.localKeyId()), "clé suivante active à son heure");
        assertTrue(p.findLocal(future.localKeyId(), T0).isPresent(), "clé suivante déjà acceptée (déchiffrement)");
        assertTrue(p.findLocal("k4.lid." + "A".repeat(44), T0).isEmpty(), "clé inconnue");

        KeyStoreSigningKeyProvider none = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, without.toString())::get, env(password)::get, clock);
        assertThrows(IllegalStateException.class, () -> none.currentLocal(T0), "aucune clé symétrique : refus");
        assertEquals(1, none.published(T0).size(), "les clés de signature restent lisibles");
    }

    @ParameterizedTest(name = "{0} : {3}")
    @DisplayName("Connexion avec les bons facteurs : 303 si le magasin est complet, 503 s'il manque la clé symétrique "
            + "ou la clé HMAC")
    @CsvSource({"complet, true, true, 303", "sans clé symétrique, false, true, 503", "sans clé HMAC, true, false, 503"})
    void missingKeyAnswers503(String label, boolean local, boolean hmac, int expected, @TempDir Path dir)
            throws Exception {
        byte[] r = new byte[24];
        new SecureRandom().nextBytes(r);
        String password = Base64Url.encode(r);
        Map<String, String> env = Map.of("KS_PASS", password);
        Path ks = dir.resolve("iam-keys.p12");
        long activation = T0.minus(Duration.ofDays(1)).getEpochSecond();
        keytool(env, "-genkeypair", "-keyalg", "Ed25519", "-alias", "mit-sign-" + activation, "-dname", "CN=iam-test",
                "-validity", "30", "-storetype", "PKCS12", "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
        secretKey(env, ks, "AES", KeyStoreSigningKeyProvider.TOTP_ALIAS);
        if (local) {
            secretKey(env, ks, "AES", "mit-local-" + activation);
        }
        if (hmac) {
            secretKey(env, ks, KeyStoreSigningKeyProvider.THROTTLE_ALGORITHM, KeyStoreSigningKeyProvider.THROTTLE_ALIAS);
        }
        assertEquals(expected, signIn(ks, password), label);
    }

    private static void secretKey(Map<String, String> env, Path ks, String algorithm, String alias) throws Exception {
        keytool(env, "-genseckey", "-keyalg", algorithm, "-keysize", "256", "-alias", alias, "-storetype", "PKCS12",
                "-keystore", ks.toString(), "-storepass:env", "KS_PASS");
    }

    /** Statut de {@code POST /oauth/authorize}, bon mot de passe et bon TOTP, pour iam assemblé sur ce magasin. */
    private static int signIn(Path ks, String password) {
        IamFixture f = new IamFixture(new PasswordHasher.Params(1024, 1, 1));
        KeyStoreSigningKeyProvider keys = new KeyStoreSigningKeyProvider(
                Map.of(KeyStoreSigningKeyProvider.PATH_PROPERTY, ks.toString())::get, env(password)::get, f.clock);
        IamComponents components = IamComponents.of(IamComponents.assemble(new IamComponents.Dependencies(f.settings,
                f.store, keyedThrottle(keys), keys,
                new PasetoGrantTokens(keys, IamFixture.CLIENT_ID, f.clock, f.random), f.revocations, f.revocations,
                f.hasher, () -> Optional.of(f.audit), f.clock, f.random)));
        UUID id = UUID.randomUUID();
        char[] accountPassword = f.randomPassword();
        byte[] totp = Totp.newSecret(f.random);
        f.store.createAccount(new Account(f.tenant, id, "medecin-h1",
                f.hasher.hash(PasswordPolicy.hashInput(CharBuffer.wrap(accountPassword))),
                new TotpSecretCipher(keys::totpKey, f.random).seal(id, totp), true, null, 0,
                List.of(Roles.CLINICIEN), "H1", ThrottlePolicy.State.CLEAR));
        byte[] verifier = new byte[32];
        f.random.nextBytes(verifier);
        return new OAuthResource(components, f.clock).authorize(TestSupport.form("response_type", "code",
                "client_id", IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT,
                "state", "etat-" + UUID.randomUUID(), "code_challenge", Pkce.challengeOf(Base64Url.encode(verifier)),
                "code_challenge_method", "S256", "tenant", f.tenant.toString(), "username", "medecin-h1",
                "password", new String(accountPassword), "totp", Totp.code(totp, Totp.step(f.clock.instant()))),
                TestSupport.connection("198.51.100.20")).getStatus();
    }

    /** Compteurs en mémoire qui calculent d'abord la clé de ligne de la base : clé HMAC absente, exception. */
    private static ThrottleStore keyedThrottle(KeyStoreSigningKeyProvider keys) {
        InMemoryThrottleStore delegate = new InMemoryThrottleStore();
        return (ThrottleStore) Proxy.newProxyInstance(KeysTest.class.getClassLoader(),
                new Class<?>[] {ThrottleStore.class}, (proxy, method, args) -> {
                    if (args != null && args.length > 1 && args[0] instanceof ThrottleStore.Scope scope) {
                        RepositoryThrottleStore.keyHash(keys.throttleKey(), scope, (String) args[1]);
                    }
                    try {
                        return method.invoke(delegate, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }

    private static Map<String, String> env(String password) {
        return Map.of(KeyStoreSigningKeyProvider.PASSWORD_ENV, password);
    }
}
