package tn.medimagetrust.api.storage;

import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.UUID;

/** Relecture d'un fichier DICOM gardé par la plateforme : déchiffré, puis comparé à l'empreinte enregistrée en base. */
public final class StoredDicom {

    /** Fichier illisible, remplacé ou différent de son empreinte : à inscrire au journal (alerte A6). */
    public static final class AlteredException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        AlteredException() {
            super("Fichier gardé illisible ou différent de son empreinte", null, false, false);
        }
    }

    private StoredDicom() {
    }

    /**
     * Octets du fichier, conformes à {@code sha256}.
     *
     * @throws AlteredException              fichier absent, illisible ou différent de son empreinte
     * @throws ServiceNotConfiguredException KEK absente du magasin
     */
    public static byte[] bytes(EncryptedFileStore files, CryptoService crypto, int kid, UUID id, byte[] sha256) {
        byte[] file;
        try {
            file = files.read(crypto, kid, id);
        } catch (ServiceNotConfiguredException e) {
            throw e;
        } catch (IllegalStateException e) {
            throw new AlteredException();
        }
        if (!MessageDigest.isEqual(sha256(file), sha256)) {
            throw new AlteredException();
        }
        return file;
    }

    /** Fichier lu et analysé ; déjà contrôlé et inscrit au journal à son arrivée. */
    public static DicomImage image(EncryptedFileStore files, CryptoService crypto, int kid, UUID id, byte[] sha256) {
        return parse(bytes(files, crypto, kid, id, sha256));
    }

    /** @throws IllegalStateException octets que la lecture DICOM refuse */
    public static DicomImage parse(byte[] file) {
        try {
            return new DicomReader(DicomAuditSink.NONE).read(new ByteArrayInputStream(file), file.length);
        } catch (DicomRejectedException e) {
            throw new IllegalStateException("Fichier DICOM gardé refusé à la relecture (" + e.reason() + ")");
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible");
        }
    }
}
