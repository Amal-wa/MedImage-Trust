package tn.medimagetrust.api.emission;

import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomWriter;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.stego.StegoService;
import tn.medimagetrust.watermark.FlowType;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.WatermarkService;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;

/**
 * Fabrique la copie d'une émission, en mémoire seulement, puis la contrôle en relisant ses octets (SEC-M03).
 *
 * <p>Copie marquée : F (empreinte du destinataire), S (référence de dossier chiffrée), W (preuve signée), dans la RONI
 * validée par une personne et nulle part ailleurs. Copie non marquée : mêmes pixels que l'original.</p>
 *
 * <p>Dans les deux cas le fichier est reconstruit et porte un nouvel identifiant : jamais l'original.</p>
 */
final class CopyMaker {

    /** La copie relue n'est pas celle qui était attendue : rien n'est émis. */
    static final class ControlException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ControlException() {
            super("Contrôle de la copie en échec", null, false, false);
        }
    }

    /**
     * Copie contrôlée.
     *
     * @param marking paramètres à garder au registre ; {@code null} pour une copie non marquée
     */
    record Copy(byte[] file, byte[] uidSha256, Marking marking) {
    }

    /** Ce que la vérification lira au registre, jamais dans la copie. */
    record Marking(int kid, byte[] proofSha256, byte[] fCommit, short profileVersion, short effectiveBits, int qimDelta,
                   short bitsStored, short pixelRepresentation, boolean signedOutput) {
    }

    private CopyMaker() {
    }

    /**
     * Copie marquée d'un original marquable.
     *
     * @throws ControlException masque différent du masque validé, ou copie relue dont la preuve n'est pas valide
     */
    static Copy marked(DicomImage original, ImageRow row, CryptoService crypto, PublicKeyStatusRegistry registry,
                       int issuer, UUID emission, UUID recipient, Instant issuedAt) throws IOException {
        int kid = crypto.activeKid();
        byte[] eid = bytes(emission);
        EmbeddingSession session = EmbeddingSession.open(original.image());
        byte[] mask = session.maskDigest();
        // Une personne a validé ce masque : aucun autre ne sert, même s'il était calculé ici.
        if (!MessageDigest.isEqual(mask, row.roniMaskSha256)
                || session.profile().profileVersion() != row.roniProfileVersion) {
            throw new ControlException();
        }
        FingerprintService fingerprint = FingerprintService.forKid(crypto, kid);
        FingerprintService.EmissionFingerprint f = fingerprint.prepare(bytes(row.id), eid, recipient.toString());
        fingerprint.embed(session.fChannel(), mask, f);
        new StegoService(crypto).embed(session, bytes(row.caseRef), eid, issuer, kid);
        WatermarkService watermark = new WatermarkService(crypto, registry);
        byte[] proof = watermark.generateWatermark(kid, issuer, emission, issuedAt, FlowType.CLINICAL,
                session.roiDigest(), mask, session.sDigest(), f.fCommit());
        session.writeW(proof);
        EmbeddingResult result = session.finish();

        ByteArrayOutputStream out = buffer(original);
        String uid = new DicomWriter().writeCopy(original, result, out);
        Marking marking = new Marking(kid, StoredDicom.sha256(proof), f.fCommit(),
                (short) session.profile().profileVersion(), (short) result.effectiveBits(), result.qimDelta(),
                (short) original.bitsStored(), (short) original.pixelRepresentation(), result.signedOutput());

        byte[] file = out.toByteArray();
        DicomImage read = reread(file, uid, original);
        PixelImage pixels = marking.signedOutput()
                ? read.signedCopyImage(marking.bitsStored(), marking.pixelRepresentation()) : read.image();
        VerificationResult verified = watermark.verifyCopy(pixels, marking.effectiveBits());
        if (!verified.valid() || !verified.emission().orElseThrow().emissionId().equals(emission)) {
            throw new ControlException();
        }
        return new Copy(file, uidSha256(uid), marking);
    }

    /** Copie non marquée (mode dégradé) : pixels identiques à l'original, contrôlés après relecture. */
    static Copy unmarked(DicomImage original) throws IOException {
        ByteArrayOutputStream out = buffer(original);
        String uid = new DicomWriter().writeUnmarkedCopy(original, out);
        byte[] file = out.toByteArray();
        PixelImage expected = original.image();
        PixelImage read = reread(file, uid, original).image();
        if (read.rows() != expected.rows() || read.cols() != expected.cols()) {
            throw new ControlException();
        }
        for (int i = 0; i < expected.pixelCount(); i++) {
            if (read.pixel(i) != expected.pixel(i)) {
                throw new ControlException();
            }
        }
        return new Copy(file, uidSha256(uid), null);
    }

    private static DicomImage reread(byte[] file, String uid, DicomImage original) {
        DicomImage read = StoredDicom.parse(file);
        if (!uid.equals(read.sopInstanceUid()) || uid.equals(original.sopInstanceUid())) {
            throw new ControlException();
        }
        return read;
    }

    /** Taille prévue : pixels sur 2 octets et en-tête ; évite les agrandissements successifs d'un tableau de 80 Mio. */
    private static ByteArrayOutputStream buffer(DicomImage original) {
        return new ByteArrayOutputStream(Math.addExact(
                Math.multiplyExact(Math.multiplyExact(original.rows(), original.cols()), 2), 64 * 1024));
    }

    private static byte[] uidSha256(String uid) {
        return StoredDicom.sha256(uid.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] bytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }
}
