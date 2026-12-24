package tn.medimagetrust.api.storage;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomReader;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.foreign.Arena;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Fichiers DICOM au repos (dossier v2.4, §8.2) : un fichier chiffré par objet, dans le répertoire de données
 * ({@value #ROOT_PROPERTY}, {@code /opt/medimage/data} en production), hors de {@code releases/} et des sites publiés.
 *
 * <ul>
 *   <li>Contenu : {@code nonce(12) ‖ chiffré ‖ étiquette(16)} de {@link CryptoService#encryptFile}, clé propre au
 *       fichier, liée à son identifiant et au kid : un fichier déplacé ou renommé ne se déchiffre pas.</li>
 *   <li>Nom : {@code files/<2 caractères>/<UUID aléatoire>}. Aucun nom d'origine, aucune métadonnée, aucun tenant
 *       sur le disque ; le lien avec l'image est en base seulement.</li>
 *   <li>Droits : répertoires 700, fichiers 600. Racine ouverte au groupe ou aux autres, lien symbolique, dossier
 *       publié ou de version : refus.</li>
 *   <li>Écriture : fichier temporaire, synchronisation, renommage atomique. Un fichier visible est complet.</li>
 * </ul>
 *
 * <p><b>Mémoire.</b> Un fichier est chiffré en flux vers le disque et déchiffré depuis sa projection en mémoire : le
 * chiffré n'occupe jamais le tas. Une lecture coûte un seul tableau, celui du clair.</p>
 *
 * <p>Ordre attendu de l'appelant : fichier d'abord, ligne en base ensuite, {@link #delete} si la transaction échoue.
 * Messages fixes : ni chemin ni identifiant.</p>
 */
@ApplicationScoped
public class EncryptedFileStore {

    /** Propriété système : racine du répertoire de données. */
    public static final String ROOT_PROPERTY = "medimage.data.path";
    /** Taille maximale d'un fichier en clair : le plafond d'import. Une copie produite reste dessous. */
    public static final int MAX_DATA_BYTES = Math.toIntExact(DicomReader.MAX_FILE_BYTES);
    /** Nonce et étiquette GCM. */
    private static final int SEAL_BYTES = 12 + 16;
    /** Âge au-delà duquel un fichier temporaire est un reste d'arrêt brutal. */
    static final Duration STALE = Duration.ofHours(1);

    private static final Set<String> FORBIDDEN_PARENTS = Set.of("releases", "current", "previous", "sites", "deployments");
    private static final String TMP = ".part";
    private static final Pattern NAME = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");

    private final Function<String, String> properties;
    private volatile Path files;

    /** Bean CDI : propriétés système du processus. */
    public EncryptedFileStore() {
        this(System::getProperty);
    }

    /** Source de configuration donnée (tests). */
    public EncryptedFileStore(Function<String, String> properties) {
        this.properties = properties;
    }

    /**
     * Chiffre et enregistre un fichier.
     *
     * @return identifiant aléatoire du fichier, à garder en base avec le kid
     * @throws IllegalArgumentException données de plus de {@link #MAX_DATA_BYTES} octets
     * @throws IllegalStateException    répertoire refusé ou écriture impossible ; aucun fichier ne reste
     */
    public UUID store(CryptoService crypto, int kid, byte[] data) {
        if (data.length > MAX_DATA_BYTES) {
            throw new IllegalArgumentException("Fichier trop grand");
        }
        return store(crypto, kid, out -> out.write(data)).id();
    }

    /** Producteur du contenu en clair ; ne garde pas le flux après son retour. */
    @FunctionalInterface
    public interface Content {
        void writeTo(OutputStream out) throws IOException;
    }

    /**
     * Fichier écrit.
     *
     * @param sha256 empreinte du contenu en clair
     */
    public record Stored(UUID id, byte[] sha256) {
    }

    /**
     * Chiffre et enregistre un fichier au fur et à mesure que {@code content} le produit : ni le clair ni le chiffré n'est
     * gardé en entier en mémoire, et le clair n'est jamais écrit sur le disque.
     *
     * @throws IllegalArgumentException plus de {@link #MAX_DATA_BYTES} octets ; aucun fichier ne reste
     * @throws IllegalStateException    répertoire refusé ou écriture impossible ; aucun fichier ne reste
     */
    public Stored store(CryptoService crypto, int kid, Content content) {
        Path root = files();
        UUID id = UUID.randomUUID();
        Path target = path(root, id);
        Path part = target.resolveSibling(id + TMP);
        byte[] sha256;
        boolean complete = false;
        try {
            createDirectory(target.getParent());
            try (FileChannel out = FileChannel.open(part, Set.of(StandardOpenOption.CREATE_NEW,
                    StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS), attributes(root, "rw-------"))) {
                Counting clear;
                try (OutputStream sealed = crypto.encryptFile(kid, bytes(id), Channels.newOutputStream(out))) {
                    clear = new Counting(sealed);
                    content.writeTo(clear);
                }
                out.force(true);
                sha256 = clear.digest.digest();
            }
            Files.move(part, target, StandardCopyOption.ATOMIC_MOVE);
            syncDirectory(target.getParent());
            complete = true;
            return new Stored(id, sha256);
        } catch (IOException e) {
            SafeLog.warn("Écriture d'un fichier chiffré en échec ({0})", e.getClass().getSimpleName());
            throw new IllegalStateException("Écriture du fichier chiffré impossible");
        } finally {
            if (!complete) {
                deleteQuietly(part);
                deleteQuietly(target);
            }
        }
    }

    /** Compte et condense le clair ; refuse de dépasser la taille maximale. */
    private static final class Counting extends FilterOutputStream {
        private final MessageDigest digest;
        private long size;

        Counting(OutputStream out) {
            super(out);
            try {
                this.digest = MessageDigest.getInstance("SHA-256");
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 indisponible");
            }
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] data, int offset, int length) throws IOException {
            size += length;
            if (size > MAX_DATA_BYTES) {
                throw new IllegalArgumentException("Fichier trop grand");
            }
            digest.update(data, offset, length);
            out.write(data, offset, length);
        }
    }

    /**
     * Lit et déchiffre un fichier.
     *
     * @throws IllegalStateException fichier absent, illisible, modifié ou d'un autre identifiant : même message
     */
    public byte[] read(CryptoService crypto, int kid, UUID id) {
        Path file = path(files(), id);
        try {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                throw new NoSuchFileException("fichier");
            }
            return decrypted(crypto, kid, id, file);
        } catch (IOException | IllegalArgumentException | InternalError e) {
            // InternalError : page du fichier projeté illisible (disque en erreur, fichier raccourci pendant la lecture).
            SafeLog.warn("Lecture d'un fichier chiffré en échec ({0})", e.getClass().getSimpleName());
            throw new IllegalStateException("Fichier chiffré illisible");
        }
    }

    /** Taille bornée avant l'allocation : un fichier remplacé ne doit pas épuiser la mémoire. */
    private static byte[] decrypted(CryptoService crypto, int kid, UUID id, Path file) throws IOException {
        try (FileChannel in = FileChannel.open(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
             Arena arena = Arena.ofConfined()) {
            long size = in.size();
            if (size < SEAL_BYTES || size > MAX_DATA_BYTES + SEAL_BYTES) {
                throw new IOException("taille");
            }
            ByteBuffer sealed = in.map(FileChannel.MapMode.READ_ONLY, 0, size, arena).asByteBuffer();
            return crypto.decryptFile(kid, bytes(id), sealed);
        }
    }

    /** Supprime un fichier écrit dont l'enregistrement en base a échoué. Sans effet s'il n'existe pas. */
    public void delete(UUID id) {
        deleteQuietly(path(files(), id));
    }

    /**
     * Supprime les fichiers temporaires laissés par un arrêt brutal (plus vieux qu'une heure). Les fichiers complets
     * ne sont jamais touchés.
     *
     * @return nombre de fichiers supprimés
     */
    public int cleanTemporaries(Instant now) {
        int deleted = 0;
        try (DirectoryStream<Path> prefixes = Files.newDirectoryStream(files(), "[0-9a-f][0-9a-f]")) {
            for (Path prefix : prefixes) {
                try (DirectoryStream<Path> parts = Files.newDirectoryStream(prefix, "*" + TMP)) {
                    for (Path part : parts) {
                        if (Files.getLastModifiedTime(part, LinkOption.NOFOLLOW_LINKS).toInstant()
                                .isBefore(now.minus(STALE)) && Files.deleteIfExists(part)) {
                            deleted++;
                        }
                    }
                }
            }
        } catch (IOException e) {
            SafeLog.warn("Nettoyage des fichiers temporaires incomplet ({0})", e.getClass().getSimpleName());
        }
        return deleted;
    }

    /**
     * Donne les identifiants des fichiers complets écrits avant {@code limit}, par paquets d'au plus un sous-répertoire. Un
     * fichier temporaire ou d'un autre nom est ignoré. Lecture seule.
     *
     * @throws IllegalStateException répertoire illisible : le parcours n'est pas complet
     */
    public void olderThan(Instant limit, Consumer<List<UUID>> batch) {
        try (DirectoryStream<Path> prefixes = Files.newDirectoryStream(files(), "[0-9a-f][0-9a-f]")) {
            for (Path prefix : prefixes) {
                List<UUID> ids = new ArrayList<>();
                try (DirectoryStream<Path> names = Files.newDirectoryStream(prefix)) {
                    for (Path file : names) {
                        String name = file.getFileName().toString();
                        if (NAME.matcher(name).matches() && name.startsWith(prefix.getFileName().toString())
                                && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                                && Files.getLastModifiedTime(file, LinkOption.NOFOLLOW_LINKS).toInstant().isBefore(limit)) {
                            ids.add(UUID.fromString(name));
                        }
                    }
                }
                if (!ids.isEmpty()) {
                    batch.accept(ids);
                }
            }
        } catch (IOException | DirectoryIteratorException e) {
            SafeLog.warn("Parcours des fichiers chiffrés en échec ({0})", e.getClass().getSimpleName());
            throw new IllegalStateException("Répertoire de données illisible");
        }
    }

    /**
     * Répertoire {@code name} de la racine des données, à côté des fichiers chiffrés, créé au besoin (700).
     *
     * @param name nom fixé par le code
     * @throws IllegalStateException racine ou répertoire refusé
     */
    public Path directory(String name) {
        return ownerOnly(files().resolveSibling(name));
    }

    /** Répertoire privé, créé au besoin ; lien symbolique, ou droits ouverts au groupe ou aux autres : refus. */
    public static Path ownerOnly(Path directory) {
        try {
            createDirectory(directory);
            if (Files.isSymbolicLink(directory)) {
                throw new IllegalStateException("Répertoire de données refusé : lien symbolique");
            }
            requireOwnerOnly(directory);
            return directory;
        } catch (IOException e) {
            throw new IllegalStateException("Répertoire de données absent ou inaccessible");
        }
    }

    /** Racine vérifiée une fois par processus, à la première utilisation. */
    private Path files() {
        Path f = files;
        if (f == null) {
            String configured = properties.apply(ROOT_PROPERTY);
            if (configured == null || configured.isBlank()) {
                throw new IllegalStateException("Répertoire de données non configuré (" + ROOT_PROPERTY + ")");
            }
            try {
                f = open(Path.of(configured));
            } catch (IOException e) {
                throw new IllegalStateException("Répertoire de données absent ou inaccessible");
            }
            files = f;
        }
        return f;
    }

    private static Path open(Path configured) throws IOException {
        if (!configured.isAbsolute() || Files.isSymbolicLink(configured) || !Files.isDirectory(configured)) {
            throw new IllegalStateException("Répertoire de données refusé : chemin absolu d'un vrai répertoire attendu");
        }
        Path root = configured.toRealPath();
        for (Path name : root) {
            if (FORBIDDEN_PARENTS.contains(name.toString())) {
                throw new IllegalStateException("Répertoire de données refusé : dossier de version ou dossier publié");
            }
        }
        requireOwnerOnly(root);
        Path files = root.resolve("files");
        createDirectory(files);
        if (Files.isSymbolicLink(files)) {
            throw new IllegalStateException("Répertoire de données refusé : lien symbolique");
        }
        requireOwnerOnly(files);
        return files;
    }

    private static void requireOwnerOnly(Path directory) throws IOException {
        if (posix(directory)) {
            Set<PosixFilePermission> open = EnumSet.copyOf(Files.getPosixFilePermissions(directory));
            open.removeAll(PosixFilePermissions.fromString("rwx------"));
            if (!open.isEmpty()) {
                throw new IllegalStateException("Répertoire de données refusé : ouvert au groupe ou aux autres (700 attendu)");
            }
        }
    }

    private static void createDirectory(Path directory) throws IOException {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            Files.createDirectories(directory, attributes(directory.getParent(), "rwx------"));
        }
    }

    private static FileAttribute<?>[] attributes(Path existing, String mode) {
        return posix(existing)
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(mode))}
                : new FileAttribute<?>[0];
    }

    private static boolean posix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    /** Rend le renommage durable (POSIX ; un répertoire ne s'ouvre pas comme un fichier sous Windows). */
    private static void syncDirectory(Path directory) throws IOException {
        if (posix(directory)) {
            try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
                channel.force(true);
            }
        }
    }

    private static Path path(Path root, UUID id) {
        String name = Objects.requireNonNull(id, "identifiant").toString();
        return root.resolve(name.substring(0, 2)).resolve(name);
    }

    private static byte[] bytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            SafeLog.warn("Suppression d'un fichier de données en échec ({0})", e.getClass().getSimpleName());
        }
    }
}
