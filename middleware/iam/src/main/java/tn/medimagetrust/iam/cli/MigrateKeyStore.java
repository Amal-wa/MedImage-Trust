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
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.keys.LocalKeySchedule;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * Migration <b>idempotente</b> du magasin de clés d'iam vers le format d'iam sans état, lancée par
 * {@code scripts/wildfly/iam-migrate-keys.sh} à l'installation ({@code install-wildfly.sh}) et à chaque déploiement
 * ({@code deploy.sh}), avant le test de fumée.
 *
 * <pre>
 *   MigrateKeyStore --jdbc-url &lt;url&gt; --db-user &lt;compte&gt; --keystore &lt;magasin.p12&gt;
 * </pre>
 *
 * <p>Ajoute seulement ce qui manque :</p>
 * <ul>
 *   <li>clé symétrique {@code mit-local-<maintenant>} (256 bits, PASETO {@code v4.local} des codes et jetons de
 *       rafraîchissement), active tout de suite, si le magasin n'en a aucune ;</li>
 *   <li>clé HMAC-SHA256 {@value KeyStoreSigningKeyProvider#THROTTLE_ALIAS} (256 bits, compteurs de ralentissement),
 *       si elle manque.</li>
 * </ul>
 *
 * <p>Les clés de signature ({@code mit-sign-…}) et la clé du TOTP ne sont jamais modifiées : elles sont recopiées
 * telles quelles, et la copie est contrôlée (mêmes alias, mêmes clés publiques) avant de remplacer le magasin.</p>
 *
 * <p><b>Rien à faire</b> (magasin complet) : aucun fichier écrit, aucune connexion à la base, aucun événement.
 * <b>Sinon</b> : le magasin complété est écrit dans une copie (même dossier, 600), relu et contrôlé ; un événement
 * {@code KEY_ROTATION} (acteur {@code system}, ressource = alias ajouté, motif {@value #REASON}) est écrit par clé
 * ajoutée ; la copie remplace alors le magasin par un renommage atomique. Audit impossible ou contrôle en échec :
 * exception, le magasin reste inchangé (échec fermé, aucune clé sans trace).</p>
 *
 * <p>Mot de passe du magasin : {@code MEDIMAGE_IAM_KEYSTORE_PASSWORD} ; mot de passe de la base : fichier désigné
 * par {@code IAM_DB_PASSWORD_FILE}. Jamais en argument.</p>
 */
public final class MigrateKeyStore {

    /** Motif des événements : clé ajoutée par la migration. */
    public static final String REASON = "key_migration";

    /** Clés que la migration peut ajouter. */
    public enum Missing {
        /** Aucune clé symétrique {@code mit-local-…}. */
        LOCAL,
        /** Pas de clé HMAC de ralentissement. */
        THROTTLE
    }

    private static final String LOCAL_PREFIX = "mit-local-";
    private static final String SIGN_PREFIX = "mit-sign-";

    private MigrateKeyStore() {
    }

    public static void main(String[] args) {
        Map<String, String> options = options(args);
        Path keystore = Path.of(options.get("--keystore"));
        char[] storePassword = RecordKeyRotation.secret(System::getenv, "MEDIMAGE_IAM_KEYSTORE_PASSWORD");
        try {
            if (missing(keystore, storePassword).isEmpty()) {
                SafeLog.info("Magasin de clés d'iam déjà complet : rien à faire");
                return;
            }
            char[] dbPassword = RecordKeyRotation.readPasswordFile(System::getenv);
            try (EntityManagerFactory emf = IamPersistence.open(options.get("--jdbc-url"), options.get("--db-user"),
                    new String(dbPassword), Map.of())) {
                List<String> added = migrate(keystore, storePassword, new RepositoryAuditSink(() -> emf),
                        Clock.systemUTC(), new SecureRandom());
                SafeLog.info("Magasin de clés d'iam migré : {0}", String.join(", ", added));
            } finally {
                Arrays.fill(dbPassword, '\0');
            }
        } finally {
            Arrays.fill(storePassword, '\0');
        }
    }

    /**
     * Clés absentes du magasin.
     *
     * @throws IllegalStateException magasin illisible (mot de passe faux, fichier absent ou abîmé)
     */
    public static Set<Missing> missing(Path keystore, char[] password) {
        return missing(load(keystore, password));
    }

    /**
     * Migre le magasin s'il le faut.
     *
     * @return alias ajoutés (vide : rien n'a changé, le fichier n'a pas été réécrit)
     * @throws IllegalStateException magasin illisible, contrôle de la copie en échec, audit impossible : le magasin
     *                               est inchangé
     */
    public static List<String> migrate(Path keystore, char[] password, AuditSink audit, Clock clock,
                                       SecureRandom random) {
        Objects.requireNonNull(audit, "audit");
        KeyStore ks = load(keystore, password);
        Set<Missing> missing = missing(ks);
        if (missing.isEmpty()) {
            return List.of();
        }
        Instant now = clock.instant();
        Map<String, String> before = signatures(ks);
        List<String> added = new ArrayList<>();
        KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(password);
        try {
            if (missing.contains(Missing.LOCAL)) {
                String alias = LOCAL_PREFIX + now.getEpochSecond();
                ks.setEntry(alias, new KeyStore.SecretKeyEntry(generate("AES", random)), protection);
                added.add(alias);
            }
            if (missing.contains(Missing.THROTTLE)) {
                ks.setEntry(KeyStoreSigningKeyProvider.THROTTLE_ALIAS, new KeyStore.SecretKeyEntry(
                        generate(KeyStoreSigningKeyProvider.THROTTLE_ALGORITHM, random)), protection);
                added.add(KeyStoreSigningKeyProvider.THROTTLE_ALIAS);
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Clé impossible à générer");
        }

        Path absolute = keystore.toAbsolutePath();
        Path copy = null;
        try {
            copy = Files.createTempFile(absolute.getParent(), absolute.getFileName() + ".migration.", ".tmp",
                    ownerOnly());
            try (OutputStream out = Files.newOutputStream(copy)) {
                ks.store(out, password);
            }
            KeyStore written = load(copy, password);
            if (!missing(written).isEmpty() || !signatures(written).equals(before)) {
                throw new IllegalStateException("Copie du magasin incomplète ou clés de signature modifiées");
            }
            for (String alias : added) {
                audit.record(new AuditEvent(TenantIds.PLATFORM, AuditEventType.KEY_ROTATION, now, "none",
                        AccountAdmin.actor(), alias, AuditOutcome.SUCCESS, REASON)); // clés de la plateforme
            }
            Files.move(copy, absolute, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            copy = null;
            return List.copyOf(added);
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Magasin de clés impossible à écrire");
        } finally {
            if (copy != null) {
                try {
                    Files.deleteIfExists(copy);
                } catch (IOException e) {
                    SafeLog.warn("Copie temporaire du magasin non supprimée");
                }
            }
        }
    }

    private static Set<Missing> missing(KeyStore ks) {
        Set<Missing> out = EnumSet.noneOf(Missing.class);
        try {
            List<String> aliases = Collections.list(ks.aliases());
            if (aliases.stream().noneMatch(a -> LocalKeySchedule.activation(a).isPresent())) {
                out.add(Missing.LOCAL);
            }
            if (!aliases.contains(KeyStoreSigningKeyProvider.THROTTLE_ALIAS)
                    || !ks.entryInstanceOf(KeyStoreSigningKeyProvider.THROTTLE_ALIAS, KeyStore.SecretKeyEntry.class)) {
                out.add(Missing.THROTTLE);
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Magasin de clés illisible");
        }
        return out;
    }

    /** Alias des clés de signature et empreinte de leur clé publique : la migration ne doit rien y changer. */
    private static Map<String, String> signatures(KeyStore ks) {
        Map<String, String> out = new HashMap<>();
        try {
            for (String alias : new TreeSet<>(Collections.list(ks.aliases()))) {
                if (alias.startsWith(SIGN_PREFIX) || KeySchedule.activation(alias).isPresent()) {
                    java.security.cert.Certificate c = ks.getCertificate(alias);
                    out.put(alias, c == null ? "" : java.util.HexFormat.of().formatHex(c.getEncoded()));
                }
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Magasin de clés illisible");
        }
        return out;
    }

    private static SecretKey generate(String algorithm, SecureRandom random) throws GeneralSecurityException {
        KeyGenerator g = KeyGenerator.getInstance(algorithm);
        g.init(256, random);
        return g.generateKey();
    }

    private static KeyStore load(Path keystore, char[] password) {
        try (InputStream in = Files.newInputStream(keystore)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, password);
            return ks;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Magasin de clés illisible");
        }
    }

    /** Copie lisible par le seul propriétaire (systèmes POSIX ; ailleurs, droits du dossier, 700). */
    private static FileAttribute<?>[] ownerOnly() {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
                    PosixFilePermissions.fromString("rw-------"))};
        }
        return new FileAttribute<?>[0];
    }

    static Map<String, String> options(String[] args) {
        if (args.length != 6) {
            throw new IllegalArgumentException("Usage : --jdbc-url <url> --db-user <compte> --keystore <magasin.p12>");
        }
        Map<String, String> out = new HashMap<>();
        for (int i = 0; i < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url", "--db-user", "--keystore" -> {
                    if (out.put(args[i], args[i + 1]) != null) {
                        throw new IllegalArgumentException("Option répétée : " + args[i]);
                    }
                }
                default -> throw new IllegalArgumentException("Option inconnue");
            }
        }
        return out;
    }
}
