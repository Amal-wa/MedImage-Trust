package tn.medimagetrust.store;

import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.crypto.CryptoService;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;

/**
 * Originaux chiffrés au repos (SEC-K03) : un fichier par image, chiffré par {@link CryptoService#encryptFile} sous la
 * clé du tenant et du kid de stockage, dans {@code <racine>/<tenant>/<id>}. Le nom est l'identifiant opaque de
 * l'image ; aucun attribut DICOM, aucun nom d'origine.
 *
 * <ul>
 *   <li>Racine ({@code medimage.storage.dir}) : dossier existant, propriété du compte de WildFly, mode 700 ; un droit
 *       de groupe ou d'autrui fait refuser toute opération (échec fermé). Dossier par tenant créé en 700.</li>
 *   <li>Écriture atomique : fichier temporaire 600 du même dossier, écrit et forcé sur disque, puis renommé
 *       ({@code ATOMIC_MOVE}). Un original n'est jamais remplacé.</li>
 *   <li>Lecture : déchiffrement puis contrôle du SHA-256 enregistré ({@code image.sha256}). Tout écart (fichier
 *       absent, illisible, étiquette GCM fausse, condensat différent) appelle {@link AlterationListener} (événement
 *       {@code ORIGINAL_HASH_MISMATCH}, alerte A6) puis lève {@link OriginalAltereException}, au message fixe.</li>
 * </ul>
 */
public final class EncryptedFileStore {

    /** Avertie d'un original altéré : le service d'audit enregistre ORIGINAL_HASH_MISMATCH et lève A6. */
    @FunctionalInterface
    public interface AlterationListener {
        /** Original {@code id} du tenant {@code tenant} illisible ou différent de son condensat. */
        void originalAltere(UUID tenant, UUID id);
    }

    /** Original illisible ou altéré ; message fixe, sans identifiant ni chemin. */
    public static final class OriginalAltereException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        OriginalAltereException() {
            super("Original altéré ou illisible");
        }
    }

    /** Stockage indisponible (racine absente ou trop ouverte, disque) ; message fixe. */
    public static final class StockageException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        StockageException() {
            super("Stockage des originaux indisponible");
        }
    }

    private static final Set<PosixFilePermission> DOSSIER = PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FICHIER = PosixFilePermissions.fromString("rw-------");
    private static final Set<PosixFilePermission> INTERDITS = EnumSet.of(
            PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE, PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ, PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE);

    private final Path racine;
    private final Function<UUID, CryptoService> cryptoDuTenant;
    private final AlterationListener alerte;

    /**
     * @param racine         dossier {@code medimage.storage.dir}
     * @param cryptoDuTenant service de chiffrement du tenant (clés du tenant seulement)
     * @param alerte         appelée avant tout refus pour altération
     */
    public EncryptedFileStore(Path racine, Function<UUID, CryptoService> cryptoDuTenant, AlterationListener alerte) {
        this.racine = Objects.requireNonNull(racine, "racine").toAbsolutePath().normalize();
        this.cryptoDuTenant = Objects.requireNonNull(cryptoDuTenant, "cryptoDuTenant");
        this.alerte = Objects.requireNonNull(alerte, "alerte");
    }

    /**
     * Chiffre et range l'original {@code id} du tenant. Refus si l'original existe déjà (un original ne change pas).
     */
    public void ecrire(UUID tenant, UUID id, int kidStockage, byte[] contenu) {
        Objects.requireNonNull(contenu, "contenu");
        Path dossier = dossierDuTenant(tenant, true);
        Path cible = dossier.resolve(id.toString());
        byte[] chiffre = cryptoDuTenant.apply(tenant).encryptFile(kidStockage, octets(id), contenu);
        Path temporaire = null;
        try {
            temporaire = posix(dossier)
                    ? Files.createTempFile(dossier, ".ecriture-", ".tmp", PosixFilePermissions.asFileAttribute(FICHIER))
                    : Files.createTempFile(dossier, ".ecriture-", ".tmp");
            try (FileChannel ch = FileChannel.open(temporaire, StandardOpenOption.WRITE)) {
                ByteBuffer b = ByteBuffer.wrap(chiffre);
                while (b.hasRemaining()) {
                    ch.write(b);
                }
                ch.force(true);
            }
            if (Files.exists(cible, LinkOption.NOFOLLOW_LINKS)) {
                throw new FileAlreadyExistsException("original");
            }
            Files.move(temporaire, cible, StandardCopyOption.ATOMIC_MOVE);
            temporaire = null;
        } catch (AtomicMoveNotSupportedException e) {
            SafeLog.error("Stockage des originaux : renommage atomique impossible, écriture refusée");
            throw new StockageException();
        } catch (IOException e) {
            SafeLog.error("Stockage des originaux : écriture refusée");
            throw new StockageException();
        } finally {
            if (temporaire != null) {
                try {
                    Files.deleteIfExists(temporaire);
                } catch (IOException e) {
                    SafeLog.error("Stockage des originaux : fichier temporaire non supprimé");
                }
            }
        }
    }

    /**
     * Original déchiffré, contrôlé contre son SHA-256 enregistré. Écart : {@link AlterationListener}, puis
     * {@link OriginalAltereException}.
     */
    public byte[] lire(UUID tenant, UUID id, int kidStockage, byte[] sha256Attendu) {
        Objects.requireNonNull(sha256Attendu, "sha256Attendu");
        Path fichier = dossierDuTenant(tenant, false).resolve(id.toString());
        byte[] clair;
        try {
            if (!Files.isRegularFile(fichier, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("absent");
            }
            byte[] chiffre = Files.readAllBytes(fichier);
            clair = cryptoDuTenant.apply(tenant).decryptFile(kidStockage, octets(id), chiffre);
        } catch (IOException | IllegalArgumentException e) {
            return altere(tenant, id);
        }
        if (!MessageDigest.isEqual(sha256(clair), sha256Attendu)) {
            Arrays.fill(clair, (byte) 0);
            return altere(tenant, id);
        }
        return clair;
    }

    /** Présence de l'original (sans le lire). */
    public boolean existe(UUID tenant, UUID id) {
        return Files.isRegularFile(dossierDuTenant(tenant, false).resolve(id.toString()), LinkOption.NOFOLLOW_LINKS);
    }

    private byte[] altere(UUID tenant, UUID id) {
        SafeLog.error("Original altéré ou illisible : lecture refusée (alerte A6)");
        try {
            alerte.originalAltere(tenant, id);
        } catch (RuntimeException e) {
            SafeLog.error("Original altéré : alerte non enregistrée");
        }
        throw new OriginalAltereException();
    }

    private Path dossierDuTenant(UUID tenant, boolean creer) {
        Objects.requireNonNull(tenant, "tenant");
        verifierDossier(racine);
        Path dossier = racine.resolve(tenant.toString());
        try {
            if (creer && !Files.exists(dossier, LinkOption.NOFOLLOW_LINKS)) {
                if (posix(racine)) {
                    Files.createDirectory(dossier, PosixFilePermissions.asFileAttribute(DOSSIER));
                } else {
                    Files.createDirectory(dossier);
                }
            }
        } catch (FileAlreadyExistsException e) {
            // créé en même temps par une autre requête : contrôlé ci-dessous
        } catch (IOException e) {
            SafeLog.error("Stockage des originaux : dossier du tenant non créé");
            throw new StockageException();
        }
        if (Files.exists(dossier, LinkOption.NOFOLLOW_LINKS)) {
            verifierDossier(dossier);
        }
        return dossier;
    }

    /** Dossier réel (pas un lien), et sur POSIX sans aucun droit de groupe ni d'autrui. */
    private static void verifierDossier(Path dossier) {
        try {
            if (!Files.isDirectory(dossier, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("dossier absent");
            }
            if (posix(dossier)) {
                Set<PosixFilePermission> p = Files.getPosixFilePermissions(dossier, LinkOption.NOFOLLOW_LINKS);
                if (p.stream().anyMatch(INTERDITS::contains)) {
                    throw new IOException("droits trop ouverts");
                }
            }
        } catch (IOException e) {
            SafeLog.error("Stockage des originaux : dossier absent ou droits trop ouverts (700 attendu)");
            throw new StockageException();
        }
    }

    private static boolean posix(Path p) {
        return Files.getFileAttributeView(p, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS) != null;
    }

    static byte[] octets(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits())
                .array();
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible", e);
        }
    }
}
