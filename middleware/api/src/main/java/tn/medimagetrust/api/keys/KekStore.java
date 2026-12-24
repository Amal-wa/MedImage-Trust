package tn.medimagetrust.api.keys;

import jakarta.enterprise.context.ApplicationScoped;
import org.wildfly.security.auth.server.IdentityCredentials;
import org.wildfly.security.credential.PasswordCredential;
import org.wildfly.security.credential.SecretKeyCredential;
import org.wildfly.security.credential.store.CredentialStore;
import org.wildfly.security.credential.store.CredentialStoreException;
import org.wildfly.security.credential.store.WildFlyElytronCredentialStoreProvider;
import org.wildfly.security.password.interfaces.ClearPassword;
import tn.medimagetrust.common.log.SafeLog;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * KEK des établissements dans un <b>magasin d'identifiants Elytron</b> (credential store, dossier v2.4, §8.2 et §8.6),
 * le même fichier que la ressource {@code /subsystem=elytron/credential-store=medimage-api-keks}
 * ({@code scripts/wildfly/api-keys.cli}) : une {@link SecretKeyCredential} de 256 bits par kid, alias
 * {@code mit-kek-<kid>}. Le magasin est ouvert avec l'API publique d'Elytron : un déploiement n'a pas d'accès pris en
 * charge à la ressource elle-même, et une KEK créée par l'outil doit être vue sans recharger le serveur.
 *
 * <p>Chemin : propriété système {@value #PATH_PROPERTY}. Mot de passe : fichier voisin {@code <chemin>.mask}, sous sa
 * forme masquée ({@link MaskedStorePassword}). <b>Le masquage n'est pas une protection</b> : qui lit les deux fichiers
 * lit les KEK. Le fichier est relu quand il change, au plus toutes les {@value #RELOAD_SECONDS} s, ou tout de suite
 * pour un kid encore inconnu (KEK créée à l'instant par l'outil d'administration).</p>
 *
 * <p>Ce magasin ne sait pas à qui est un kid : {@link TenantKeyProvider} le vérifie en base. Magasin ou mot de passe
 * absent : {@link IllegalStateException} (échec fermé), sans détail sur les clés.</p>
 */
@ApplicationScoped
public class KekStore {

    /** Propriété système : chemin du magasin d'identifiants. */
    public static final String PATH_PROPERTY = "medimage.api.credential-store.path";
    /** Suffixe du fichier voisin qui contient le mot de passe masqué. */
    public static final String MASK_SUFFIX = ".mask";
    /** Intervalle minimal entre deux contrôles du fichier. */
    static final int RELOAD_SECONDS = 10;

    private static final Pattern ALIAS = Pattern.compile("mit-kek-(0|[1-9][0-9]{0,4})");
    private static final int KEK_BYTES = 32;
    private static final String UNREADABLE = "Magasin des KEK illisible";

    private record Loaded(FileTime modified, long size, SortedMap<Integer, SecretKey> keks) {
    }

    private final Function<String, String> properties;
    private final Clock clock;
    private Loaded loaded;
    private Instant lastCheck = Instant.EPOCH;

    /** Bean CDI : propriétés système. */
    public KekStore() {
        this(System::getProperty, Clock.systemUTC());
    }

    /** Sources de configuration données (tests). */
    public KekStore(Function<String, String> properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
    }

    /** KEK de ce kid, si le magasin la contient. */
    public Optional<SecretKey> kek(int kid) {
        SecretKey key = current(false).get(kid);
        return Optional.ofNullable(key != null ? key : current(true).get(kid));
    }

    /** Toutes les KEK, pour l'export et le contrôle ; vide si le fichier n'existe pas encore. */
    public SortedMap<Integer, SecretKey> all() {
        return Files.exists(path()) ? current(true) : Collections.emptySortedMap();
    }

    /**
     * Ajoute des KEK. Aucune KEK présente n'est remplacée : la même valeur est ignorée, une valeur différente fait
     * tout refuser. Écriture dans une copie, puis remplacement atomique, sous verrou de fichier.
     *
     * @return nombre de KEK ajoutées
     * @throws IllegalArgumentException un kid est déjà présent avec une autre valeur ; rien n'est écrit
     * @throws IllegalStateException    magasin illisible ou impossible à écrire ; rien n'est changé
     */
    public synchronized int add(Map<Integer, SecretKey> keks) {
        Path target = path();
        Path directory = target.getParent();
        Path copy = null;
        try (FileChannel guard = FileChannel.open(directory.resolve(target.getFileName() + ".lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock ignored = guard.lock()) {
            SortedMap<Integer, SecretKey> merged = new TreeMap<>(
                    Files.exists(target) ? read(target) : Map.of());
            int before = merged.size();
            for (Map.Entry<Integer, SecretKey> e : keks.entrySet()) {
                SecretKey present = merged.putIfAbsent(e.getKey(), checked(e.getValue()));
                if (present != null && !Arrays.equals(present.getEncoded(), e.getValue().getEncoded())) {
                    throw new IllegalArgumentException("Une KEK différente existe déjà pour ce kid");
                }
            }
            if (merged.size() == before) {
                return 0;
            }
            copy = directory.resolve("kek-" + UUID.randomUUID() + ".tmp");
            CredentialStore written = open(copy, target, true);
            for (Map.Entry<Integer, SecretKey> e : merged.entrySet()) {
                // « AES » n'est qu'une étiquette exigée par PKCS#12 ; la KEK ne sert qu'à HKDF.
                written.store("mit-kek-" + e.getKey(), new SecretKeyCredential(
                        new SecretKeySpec(e.getValue().getEncoded(), "AES")));
            }
            written.flush();
            ownerOnly(copy);
            try (FileChannel channel = FileChannel.open(copy, StandardOpenOption.WRITE)) {
                channel.force(true);
            }
            if (!sameKeys(merged, read(copy, target))) {
                throw new IllegalStateException("Magasin des KEK : relecture différente");
            }
            Files.move(copy, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            copy = null;
            loaded = null;
            return merged.size() - before;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Magasin des KEK impossible à écrire");
        } finally {
            deleteQuietly(copy);
        }
    }

    private synchronized SortedMap<Integer, SecretKey> current(boolean now) {
        Instant t = clock.instant();
        if (loaded != null && !now && Duration.between(lastCheck, t).abs().toSeconds() < RELOAD_SECONDS) {
            return loaded.keks();
        }
        Path file = path();
        try {
            FileTime modified = Files.getLastModifiedTime(file);
            long size = Files.size(file);
            if (loaded == null || !loaded.modified().equals(modified) || loaded.size() != size) {
                loaded = new Loaded(modified, size, Collections.unmodifiableSortedMap(read(file)));
            }
            lastCheck = t;
            return loaded.keks();
        } catch (IOException | GeneralSecurityException e) {
            loaded = null;
            SafeLog.warn("Magasin des KEK illisible ({0}) : opérations refusées", e.getClass().getSimpleName());
            throw new IllegalStateException(UNREADABLE);
        }
    }

    private static SortedMap<Integer, SecretKey> read(Path file) throws IOException, GeneralSecurityException {
        return read(file, file);
    }

    private static SortedMap<Integer, SecretKey> read(Path file, Path store)
            throws IOException, GeneralSecurityException {
        CredentialStore opened = open(file, store, false);
        SortedMap<Integer, SecretKey> keks = new TreeMap<>();
        for (String alias : opened.getAliases()) {
            Matcher m = ALIAS.matcher(alias);
            SecretKeyCredential kek = m.matches() ? opened.retrieve(alias, SecretKeyCredential.class) : null;
            if (kek != null) {
                keks.put(Integer.parseInt(m.group(1)), checked(kek.getSecretKey()));
            }
        }
        return keks;
    }

    /** Ouvre le fichier avec le mot de passe masqué du magasin {@code store} ; {@code create} : nouveau fichier. */
    private static CredentialStore open(Path file, Path store, boolean create)
            throws IOException, GeneralSecurityException {
        char[] password = MaskedStorePassword.read(Path.of(store + MASK_SUFFIX));
        try {
            CredentialStore opened = CredentialStore.getInstance("KeyStoreCredentialStore",
                    new WildFlyElytronCredentialStoreProvider());
            opened.initialize(Map.of("location", file.toString(), "keyStoreType", "PKCS12",
                            "create", Boolean.toString(create), "modifiable", Boolean.toString(create)),
                    new CredentialStore.CredentialSourceProtectionParameter(IdentityCredentials.NONE.withCredential(
                            new PasswordCredential(ClearPassword.createRaw(ClearPassword.ALGORITHM_CLEAR, password)))));
            return opened;
        } catch (CredentialStoreException e) {
            // Sans la cause : elle peut citer le chemin ou l'état interne du magasin.
            throw new GeneralSecurityException("Magasin des KEK refusé");
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static SecretKey checked(SecretKey key) {
        byte[] raw = key.getEncoded();
        try {
            if (raw == null || raw.length != KEK_BYTES) {
                throw new IllegalStateException("KEK de 32 octets attendue");
            }
            return new SecretKeySpec(raw, "HKDF-SHA256");
        } finally {
            if (raw != null) {
                Arrays.fill(raw, (byte) 0);
            }
        }
    }

    private static boolean sameKeys(Map<Integer, SecretKey> a, Map<Integer, SecretKey> b) {
        return a.keySet().equals(b.keySet()) && a.entrySet().stream()
                .allMatch(e -> Arrays.equals(e.getValue().getEncoded(), b.get(e.getKey()).getEncoded()));
    }

    private Path path() {
        String path = properties.apply(PATH_PROPERTY);
        if (path == null || path.isBlank()) {
            throw new IllegalStateException("Magasin des KEK non configuré (" + PATH_PROPERTY + ")");
        }
        return Path.of(path).toAbsolutePath();
    }

    private static void ownerOnly(Path file) throws IOException {
        if (file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
    }

    private static void deleteQuietly(Path copy) {
        if (copy != null) {
            try {
                Files.deleteIfExists(copy);
            } catch (IOException e) {
                SafeLog.warn("Copie temporaire du magasin des KEK non supprimée");
            }
        }
    }

    /** N'imprime ni kid ni octet de clé. */
    @Override
    public String toString() {
        return "KekStore[contenu masqué]";
    }
}
