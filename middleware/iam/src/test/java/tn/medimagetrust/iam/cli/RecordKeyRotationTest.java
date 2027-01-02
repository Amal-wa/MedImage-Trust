package tn.medimagetrust.iam.cli;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Audit de la rotation des clés ({@link RecordKeyRotation}) : l'événement {@code KEY_ROTATION} est écrit par l'outil
 * de rotation, après vérification de la copie du magasin, et jamais déduit de la mémoire d'une instance. Échec
 * d'écriture ou magasin incomplet : exception (le script n'installe pas les nouvelles clés).
 */
@Tag("SEC02")
@DisplayName("Rotation des clés : KEY_ROTATION écrit par l'outil de rotation, magasin vérifié, échec fermé")
class RecordKeyRotationTest {

    private static final long ACTIVATION = 1_796_000_000L;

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

    private static String password() {
        byte[] r = new byte[24];
        new SecureRandom().nextBytes(r);
        return Base64Url.encode(r);
    }

    @Test
    @DisplayName("SEC01 événement : KEY_ROTATION, acteur de l'outil, ressource mit-sign-<activation>, motif key_scheduled")
    void event() {
        TestSupport.RecordingAuditSink sink = new TestSupport.RecordingAuditSink();
        TestSupport.MutableClock clock = new TestSupport.MutableClock(Instant.parse("2026-12-01T10:00:00Z"));
        RecordKeyRotation.record(sink, ACTIVATION, clock);
        assertEquals(1, sink.events.size());
        AuditEvent e = sink.events.get(0);
        assertEquals(AuditEventType.KEY_ROTATION, e.type());
        assertEquals(AccountAdmin.actor(), e.actor(), "SEC01 : la personne qui lance l'outil");
        assertEquals("mit-sign-" + ACTIVATION, e.resource());
        assertEquals(AuditOutcome.SUCCESS, e.outcome());
        assertEquals(RecordKeyRotation.REASON, e.reason());
        assertEquals(clock.instant(), e.timestamp());
    }

    @Test
    @DisplayName("Audit impossible : exception (le script garde l'ancien magasin)")
    void auditFailureIsFatal() {
        assertThrows(IllegalStateException.class, () -> RecordKeyRotation.record(event -> {
            throw new IllegalStateException("journal en panne");
        }, ACTIVATION, java.time.Clock.systemUTC()));
    }

    @Test
    @DisplayName("Copie du magasin vérifiée : clé de signature de l'activation et clé symétrique exigées ; mauvais "
            + "mot de passe refusé")
    void keyStoreVerified(@TempDir Path dir) throws Exception {
        String password = password();
        Map<String, String> env = Map.of("KS_PASS", password);
        Path complete = dir.resolve("complet.p12");
        Path noLocal = dir.resolve("sans-cle-locale.p12");
        for (Path ks : new Path[] {complete, noLocal}) {
            keytool(env, "-genkeypair", "-keyalg", "Ed25519", "-alias", "mit-sign-" + ACTIVATION, "-dname",
                    "CN=iam-test", "-validity", "30", "-storetype", "PKCS12", "-keystore", ks.toString(),
                    "-storepass:env", "KS_PASS");
            keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias",
                    KeyStoreSigningKeyProvider.TOTP_ALIAS, "-storetype", "PKCS12", "-keystore", ks.toString(),
                    "-storepass:env", "KS_PASS");
        }
        keytool(env, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-alias", "mit-local-" + ACTIVATION,
                "-storetype", "PKCS12", "-keystore", complete.toString(), "-storepass:env", "KS_PASS");

        RecordKeyRotation.verifyKeyStore(complete, password.toCharArray(), ACTIVATION);
        assertThrows(IllegalStateException.class,
                () -> RecordKeyRotation.verifyKeyStore(complete, password.toCharArray(), ACTIVATION + 1),
                "clé de signature d'une autre activation");
        assertThrows(IllegalStateException.class,
                () -> RecordKeyRotation.verifyKeyStore(noLocal, password.toCharArray(), ACTIVATION),
                "aucune clé symétrique");
        assertThrows(IllegalStateException.class,
                () -> RecordKeyRotation.verifyKeyStore(complete, ("x" + password).toCharArray(), ACTIVATION),
                "mauvais mot de passe");
        assertThrows(IllegalStateException.class,
                () -> RecordKeyRotation.verifyKeyStore(dir.resolve("absent.p12"), password.toCharArray(), ACTIVATION));
    }

    @Test
    @DisplayName("Options : quatre exactement, activation sur 10 chiffres ; mot de passe de la base lu dans un fichier")
    void options(@TempDir Path dir) throws Exception {
        Map<String, String> o = RecordKeyRotation.options(new String[] {"--jdbc-url", "jdbc:postgresql://h/b",
            "--db-user", "iam", "--keystore", "copie.p12", "--activation", String.valueOf(ACTIVATION)});
        assertEquals("iam", o.get("--db-user"));
        assertThrows(IllegalArgumentException.class, () -> RecordKeyRotation.options(new String[] {"--jdbc-url",
            "u", "--db-user", "iam", "--keystore", "k", "--activation", "17"}));
        assertThrows(IllegalArgumentException.class, () -> RecordKeyRotation.options(new String[] {"--jdbc-url",
            "u", "--db-user", "iam", "--keystore", "k", "--password", "x"}));
        assertThrows(IllegalArgumentException.class, () -> RecordKeyRotation.options(new String[] {"--jdbc-url",
            "u"}));

        Path file = dir.resolve("db.pass");
        String secret = password();
        Files.writeString(file, secret + "\n");
        assertArrayEquals(secret.toCharArray(),
                RecordKeyRotation.readPasswordFile(Map.of("IAM_DB_PASSWORD_FILE", file.toString())::get));
        assertThrows(IllegalStateException.class, () -> RecordKeyRotation.readPasswordFile(k -> null));
        Files.writeString(file, "\n");
        assertThrows(IllegalStateException.class,
                () -> RecordKeyRotation.readPasswordFile(Map.of("IAM_DB_PASSWORD_FILE", file.toString())::get));
    }
}
