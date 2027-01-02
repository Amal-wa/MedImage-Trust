package tn.medimagetrust.iam.cli;

import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.keys.KeySchedule;
import tn.medimagetrust.iam.keys.LocalKeySchedule;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.time.Clock;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * Événement d'audit {@code KEY_ROTATION} d'une rotation des clés d'iam, écrit par {@code scripts/wildfly/
 * iam-rotate-key.sh} <b>avant</b> que la nouvelle clé n'entre dans le magasin. Le journal de rotation ne dépend donc
 * d'aucune mémoire d'instance : il est écrit une fois, par l'outil qui fait la rotation, quelle que soit l'instance
 * d'iam qui signera ensuite.
 *
 * <pre>
 *   RecordKeyRotation --jdbc-url &lt;url&gt; --db-user &lt;compte&gt; --keystore &lt;copie.p12&gt; --activation &lt;secondes Unix&gt;
 * </pre>
 *
 * <ul>
 *   <li>Le magasin donné est la <b>copie</b> que le script vient de compléter : l'outil vérifie qu'elle s'ouvre avec
 *       le mot de passe ({@code MEDIMAGE_IAM_KEYSTORE_PASSWORD}) et contient {@code mit-sign-<activation>} et une clé
 *       symétrique {@code mit-local-…} ; sinon rien n'est écrit.</li>
 *   <li>Mot de passe de la base : fichier désigné par {@code IAM_DB_PASSWORD_FILE} (600), jamais en argument. Le
 *       compte est celui d'iam (membre de {@code app_role} : écriture de {@code audit_log}).</li>
 *   <li>Événement : acteur {@code system}, ressource {@code mit-sign-<activation>}, motif {@code key_scheduled}.
 *       Échec d'écriture : exception, code de sortie non nul ; le script n'installe alors pas la copie (échec fermé :
 *       aucune rotation sans trace).</li>
 * </ul>
 */
public final class RecordKeyRotation {

    /** Motif de l'événement : clé ajoutée, active à l'heure de son alias. */
    public static final String REASON = "key_scheduled";

    private RecordKeyRotation() {
    }

    public static void main(String[] args) {
        Map<String, String> options = options(args);
        Path keystore = Path.of(options.get("--keystore"));
        long activation = Long.parseLong(options.get("--activation"));
        char[] storePassword = secret(System::getenv, "MEDIMAGE_IAM_KEYSTORE_PASSWORD");
        char[] dbPassword = readPasswordFile(System::getenv);
        try {
            verifyKeyStore(keystore, storePassword, activation);
            try (EntityManagerFactory emf = IamPersistence.open(options.get("--jdbc-url"), options.get("--db-user"),
                    new String(dbPassword), Map.of())) {
                record(new RepositoryAuditSink(() -> emf), activation, Clock.systemUTC());
            }
        } finally {
            Arrays.fill(storePassword, '\0');
            Arrays.fill(dbPassword, '\0');
        }
        SafeLog.info("Rotation des clés d'iam auditée : mit-sign-{0}", activation);
    }

    /**
     * Vérifie la copie du magasin : lisible avec le mot de passe, clé de signature {@code mit-sign-<activation>}
     * présente, au moins une clé symétrique {@code mit-local-…}.
     *
     * @throws IllegalStateException magasin illisible ou incomplet
     */
    static void verifyKeyStore(Path keystore, char[] password, long activation) {
        try (InputStream in = Files.newInputStream(keystore)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, password);
            String sign = "mit-sign-" + activation;
            if (KeySchedule.activation(sign).isEmpty() || !ks.isKeyEntry(sign)) {
                throw new IllegalStateException("Clé de signature " + sign + " absente du magasin");
            }
            boolean local = Collections.list(ks.aliases()).stream()
                    .anyMatch(a -> LocalKeySchedule.activation(a).isPresent());
            if (!local) {
                throw new IllegalStateException("Aucune clé symétrique mit-local-… dans le magasin");
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Magasin de clés illisible");
        }
    }

    /**
     * Écrit l'événement {@code KEY_ROTATION}, dans la chaîne du tenant plateforme : une seule paire de signature sert
     * tous les tenants.
     *
     * @throws RuntimeException écriture impossible (le script n'installe pas la nouvelle clé)
     */
    static void record(AuditSink sink, long activation, Clock clock) {
        Objects.requireNonNull(sink, "sink").record(new AuditEvent(TenantIds.PLATFORM, AuditEventType.KEY_ROTATION,
                clock.instant(), "none", AccountAdmin.actor(), "mit-sign-" + activation,
                AuditOutcome.SUCCESS, REASON));
    }

    static Map<String, String> options(String[] args) {
        if (args.length != 8) {
            throw new IllegalArgumentException("Usage : --jdbc-url <url> --db-user <compte> --keystore <copie.p12> "
                    + "--activation <secondes Unix>");
        }
        Map<String, String> out = new java.util.HashMap<>();
        for (int i = 0; i < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url", "--db-user", "--keystore", "--activation" -> {
                    if (out.put(args[i], args[i + 1]) != null) {
                        throw new IllegalArgumentException("Option répétée : " + args[i]);
                    }
                }
                default -> throw new IllegalArgumentException("Option inconnue");
            }
        }
        if (!out.get("--activation").matches("[0-9]{10}")) {
            throw new IllegalArgumentException("Activation : secondes Unix sur 10 chiffres");
        }
        return out;
    }

    static char[] secret(Function<String, String> env, String name) {
        String v = env.apply(name);
        if (v == null || v.isEmpty()) {
            throw new IllegalStateException(name + " requis");
        }
        return v.toCharArray();
    }

    /** Mot de passe de la base, lu dans le fichier {@code IAM_DB_PASSWORD_FILE} (première ligne). */
    static char[] readPasswordFile(Function<String, String> env) {
        String file = env.apply("IAM_DB_PASSWORD_FILE");
        if (file == null || file.isEmpty()) {
            throw new IllegalStateException("IAM_DB_PASSWORD_FILE requis");
        }
        try {
            String content = Files.readString(Path.of(file), StandardCharsets.UTF_8);
            int end = content.indexOf('\n');
            String line = (end < 0 ? content : content.substring(0, end)).strip();
            if (line.isEmpty()) {
                throw new IllegalStateException("Mot de passe de la base vide");
            }
            return line.toCharArray();
        } catch (IOException e) {
            throw new IllegalStateException("Fichier du mot de passe de la base illisible");
        }
    }
}
