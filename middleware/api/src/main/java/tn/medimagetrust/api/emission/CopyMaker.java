package tn.medimagetrust.api.emission;

import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomWriter;
import tn.medimagetrust.dicom.ResearchHeader;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.stego.StegoService;
import tn.medimagetrust.watermark.FlowType;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.WatermarkService;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Fabrique la copie d'une émission, l'écrit chiffrée, puis la contrôle en relisant le fichier écrit (SEC-M03).
 *
 * <p>Copie marquée : F (empreinte du destinataire), S (référence de dossier chiffrée), W (preuve signée), dans la RONI
 * validée par une personne et nulle part ailleurs. Copie non marquée : mêmes pixels que l'original. Dans les deux cas le
 * fichier est reconstruit et porte un nouvel identifiant : jamais l'original.</p>
 *
 * <p><b>Mémoire.</b> Deux temps, chacun dans sa méthode : l'original et la copie de travail pendant la fabrication, puis la
 * copie relue seule. La copie est chiffrée au fil de son écriture : aucun tableau ne la contient en clair avant la
 * relecture. Au plus deux images à la fois, au lieu de cinq.</p>
 */
final class CopyMaker {

    /** La copie relue n'est pas celle qui était attendue : rien n'est émis. */
    static final class ControlException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ControlException() {
            super("Contrôle de la copie en échec", null, false, false);
        }
    }

    /** Où la copie est écrite, et d'où elle est relue. L'appelant supprime le fichier si la fabrication échoue. */
    interface Shelf {
        EncryptedFileStore.Stored write(EncryptedFileStore.Content content);

        /** Octets du fichier écrit, conformes à son empreinte. */
        byte[] read(EncryptedFileStore.Stored file);
    }

    /**
     * Ce qui change d'un flux à l'autre.
     *
     * @param token      jeton de liaison S permis ; sinon 64 octets aléatoires (RM02)
     * @param pseudonyms remplacement des UID d'un export de recherche ; {@code null} pour une copie clinique
     */
    record Recipe(FlowType flow, boolean token, Function<String, byte[]> pseudonyms) {
        static final Recipe CLINICAL = new Recipe(FlowType.CLINICAL, true, null);
    }

    /**
     * Copie contrôlée.
     *
     * @param marking paramètres à garder au registre ; {@code null} pour une copie non marquée
     */
    record Copy(EncryptedFileStore.Stored file, byte[] uidSha256, Marking marking) {
    }

    /**
     * Ce que la vérification lira au registre, jamais dans la copie.
     *
     * @param tokenVersion version du jeton S ; 0 : copie sans jeton
     */
    record Marking(int kid, byte[] proofSha256, byte[] fCommit, short tokenVersion, short profileVersion,
                   short effectiveBits, int qimDelta, short bitsStored, short pixelRepresentation, boolean signedOutput) {
    }

    /** Copie écrite, pas encore contrôlée. {@code pixels} : empreinte des pixels attendus d'une copie non marquée. */
    private record Draft(EncryptedFileStore.Stored file, String uid, String originalUid, Marking marking, byte[] pixels) {
    }

    private CopyMaker() {
    }

    /**
     * Copie marquée d'un original marquable.
     *
     * @param original lu une fois ; rien n'en reste en mémoire après la fabrication
     * @throws ControlException masque différent du masque validé, ou copie relue dont la preuve n'est pas valide
     */
    static Copy marked(Supplier<DicomImage> original, ImageRow row, CryptoService crypto,
                       PublicKeyStatusRegistry registry, int issuer, UUID emission, UUID recipient, Instant issuedAt,
                       Recipe recipe, Shelf shelf) {
        Draft draft = mark(original.get(), row, crypto, registry, issuer, emission, recipient, issuedAt, recipe, shelf);
        DicomImage read = reread(draft, shelf);
        if (recipe.pseudonyms() != null) {
            ResearchHeader.requireClean(read);
        }
        Marking m = draft.marking();
        PixelImage pixels = m.signedOutput() ? read.signedCopyImage(m.bitsStored(), m.pixelRepresentation()) : read.image();
        VerificationResult verified = new WatermarkService(crypto, registry).verifyCopy(pixels, m.effectiveBits());
        if (!verified.valid() || !verified.emission().orElseThrow().emissionId().equals(emission)) {
            throw new ControlException();
        }
        return new Copy(draft.file(), uidSha256(draft.uid()), m);
    }

    private static Draft mark(DicomImage original, ImageRow row, CryptoService crypto, PublicKeyStatusRegistry registry,
                              int issuer, UUID emission, UUID recipient, Instant issuedAt, Recipe recipe, Shelf shelf) {
        ProcessingQueue.checkpoint();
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
        StegoService stego = new StegoService(crypto);
        if (recipe.token()) {
            stego.embed(session, bytes(row.caseRef), eid, issuer, kid);
        } else {
            stego.embedWithoutToken(session);
        }
        byte[] proof = new WatermarkService(crypto, registry).generateWatermark(kid, issuer, emission, issuedAt,
                recipe.flow(), session.roiDigest(), mask, session.sDigest(), f.fCommit());
        session.writeW(proof);
        EmbeddingResult result = session.finish();
        ProcessingQueue.checkpoint();

        String[] uid = new String[1];
        EncryptedFileStore.Stored file = shelf.write(out -> uid[0] = recipe.pseudonyms() == null
                ? new DicomWriter().writeCopy(original, result, out)
                : new DicomWriter().writeResearchCopy(original, result, recipe.pseudonyms(), out));
        return new Draft(file, uid[0], original.sopInstanceUid(), new Marking(kid, StoredDicom.sha256(proof), f.fCommit(),
                (short) (recipe.token() ? StegoService.TOKEN_S_VERSION : 0), (short) session.profile().profileVersion(),
                (short) result.effectiveBits(), result.qimDelta(), (short) original.bitsStored(),
                (short) original.pixelRepresentation(), result.signedOutput()), null);
    }

    /** Copie non marquée (mode dégradé) : pixels identiques à l'original, contrôlés après relecture. */
    static Copy unmarked(Supplier<DicomImage> original, Shelf shelf) {
        Draft draft = rewrite(original.get(), shelf);
        if (!MessageDigest.isEqual(pixels(reread(draft, shelf).image()), draft.pixels())) {
            throw new ControlException();
        }
        return new Copy(draft.file(), uidSha256(draft.uid()), null);
    }

    private static Draft rewrite(DicomImage original, Shelf shelf) {
        ProcessingQueue.checkpoint();
        String[] uid = new String[1];
        EncryptedFileStore.Stored file = shelf.write(out -> uid[0] = new DicomWriter().writeUnmarkedCopy(original, out));
        return new Draft(file, uid[0], original.sopInstanceUid(), null, pixels(original.image()));
    }

    /** Relit le fichier écrit, tel qu'il est sur le disque. */
    private static DicomImage reread(Draft draft, Shelf shelf) {
        ProcessingQueue.checkpoint();
        DicomImage read;
        try {
            read = StoredDicom.parse(shelf.read(draft.file()));
        } catch (IllegalStateException e) {
            throw new ControlException();
        }
        if (!draft.uid().equals(read.sopInstanceUid()) || draft.uid().equals(draft.originalUid())) {
            throw new ControlException();
        }
        return read;
    }

    /** Empreinte des dimensions et de toutes les valeurs de pixels. */
    private static byte[] pixels(PixelImage image) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponible");
        }
        ByteBuffer chunk = ByteBuffer.allocate(64 * 1024);
        chunk.putInt(image.rows()).putInt(image.cols());
        for (int i = 0; i < image.pixelCount(); i++) {
            if (chunk.remaining() < Integer.BYTES) {
                digest.update(chunk.flip());
                chunk.clear();
            }
            chunk.putInt(image.pixel(i));
        }
        digest.update(chunk.flip());
        return digest.digest();
    }

    static byte[] uidSha256(String uid) {
        return StoredDicom.sha256(uid.getBytes(StandardCharsets.US_ASCII));
    }

    static byte[] bytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }
}
