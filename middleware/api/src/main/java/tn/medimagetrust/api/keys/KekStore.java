package tn.medimagetrust.api.keys;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.common.log.SafeLog;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * KEK des établissements dans un magasin <b>PKCS#12</b>, le même fichier que la ressource Elytron
 * {@code /subsystem=elytron/key-store=medimage-api-keys} ({@code scripts/wildfly/api-keys.cli}) : une entrée
 * {@code SecretKeyEntry} de 256 bits par kid, alias {@code mit-kek-<kid>}. Même modèle que le magasin d'iam, dans un
 * fichier et avec un mot de passe distincts.
 *
 * <p>Chemin : propriété système {@value #PATH_PROPERTY}. Mot de passe : variable d'environnement
 * {@value #PASSWORD_ENV}. Le fichier est relu quand il change, au plus toutes les {@value #RELOAD_SECONDS} s, ou tout
 * de suite pour un kid encore inconnu (KEK créée à l'instant par l'outil d'administration).</p>
 *
 * <p>Ce magasin ne sait pas à qui est un kid : {@link TenantKeyProvider} le vérifie en base. Magasin ou mot de passe
 * absent : {@link IllegalStateException} (échec fermé), sans détail sur les clés.</p>
 */
@ApplicationScoped
public class KekStore {

    /** Propriété système : chemin du magasin PKCS#12. */
    public static final String PATH_PROPERTY = "medimage.api.keystore.path";
    /** Variable d'environnement : mot de passe du magasin. */
    public static final String PASSWORD_ENV = "MEDIMAGE_API_KEYSTORE_PASSWORD";
    /** Intervalle minimal entre deux contrôles du fichier. */
    static final int RELOAD_SECONDS = 10;

    private static final Pattern ALIAS = Pattern.compile("mit-kek-(0|[1-9][0-9]{0,4})");
    private static final int KEK_BYTES = 32;
    private static final String UNREADABLE = "Magasin des KEK illisible";

    private record Loaded(FileTime modified, long size, SortedMap<Integer, SecretKey> keks) {
    }

    private final Function<String, String> properties;
    private final Function<String, String> environment;
    private final Clock clock;
    private Loaded loaded;
    private Instant lastCheck = Instant.EPOCH;

    /** Bean CDI : propriétés système et environnement du processus. */
    public KekStore() {
        this(System::getProperty, System::getenv, Clock.systemUTC());
    }

    /** Sources de configuration données (tests). */
    public KekStore(Function<String, String> properties, Function<String, String> environment, Clock clock) {
        this.properties = properties;
        this.environment = environment;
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
        char[] password = password();
        try (FileChannel guard = FileChannel.open(directory.resolve(target.getFileName() + ".lock"),
                StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock ignored = guard.lock()) {
            SortedMap<Integer, SecretKey> merged = new TreeMap<>(
                    Files.exists(target) ? read(target, password) : Map.of());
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
            copy = Files.createTempFile(directory, "kek-", ".tmp", ownerOnly(directory));
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(null, password);
            KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
            for (Map.Entry<Integer, SecretKey> e : merged.entrySet()) {
                // « AES » n'est qu'une étiquette lisible par keytool ; la KEK ne sert qu'à HKDF.
                ks.setEntry("mit-kek-" + e.getKey(), new KeyStore.SecretKeyEntry(
                        new SecretKeySpec(e.getValue().getEncoded(), "AES")), protection);
            }
            try (FileChannel channel = FileChannel.open(copy, StandardOpenOption.WRITE)) {
                OutputStream out = Channels.newOutputStream(channel);
                ks.store(out, password);
                out.flush();
                channel.force(true);
            }
            if (!sameKeys(merged, read(copy, password))) {
                throw new IllegalStateException("Magasin des KEK : relecture différente");
            }
            Files.move(copy, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            copy = null;
            loaded = null;
            return merged.size() - before;
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Magasin des KEK impossible à écrire");
        } finally {
            Arrays.fill(password, '\0');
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
                char[] password = password();
                try {
                    loaded = new Loaded(modified, size, Collections.unmodifiableSortedMap(read(file, password)));
                } finally {
                    Arrays.fill(password, '\0');
                }
            }
            lastCheck = t;
            return loaded.keks();
        } catch (IOException | GeneralSecurityException e) {
            loaded = null;
            SafeLog.warn("Magasin des KEK illisible ({0}) : opérations refusées", e.getClass().getSimpleName());
            throw new IllegalStateException(UNREADABLE);
        }
    }

    private static SortedMap<Integer, SecretKey> read(Path file, char[] password)
            throws IOException, GeneralSecurityException {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            ks.load(in, password);
        }
        KeyStore.ProtectionParameter protection = new KeyStore.PasswordProtection(password);
        SortedMap<Integer, SecretKey> keks = new TreeMap<>();
        for (String alias : Collections.list(ks.aliases())) {
            Matcher m = ALIAS.matcher(alias);
            if (m.matches() && ks.getEntry(alias, protection) instanceof KeyStore.SecretKeyEntry entry) {
                keks.put(Integer.parseInt(m.group(1)), checked(entry.getSecretKey()));
            }
        }
        return keks;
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

    private char[] password() {
        String password = environment.apply(PASSWORD_ENV);
        if (password == null || password.isEmpty()) {
            throw new IllegalStateException("Mot de passe du magasin des KEK absent (" + PASSWORD_ENV + ")");
        }
        return password.toCharArray();
    }

    private static FileAttribute<?>[] ownerOnly(Path directory) {
        return directory.getFileSystem().supportedFileAttributeViews().contains("posix")
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rw-------"))}
                : new FileAttribute<?>[0];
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
