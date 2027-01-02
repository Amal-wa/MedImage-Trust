package tn.medimagetrust.api.images;

import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.jobs.ProcessingTimeoutException;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.embedding.EmbeddingException;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniProfile;
import tn.medimagetrust.fingerprint.FingerprintService;

import java.security.SecureRandom;
import java.util.UUID;

/**
 * Zone proposée, puis essai de marquage sur cette zone : l'image peut-elle porter W, S et F ?
 *
 * <p>L'essai suit le même chemin qu'une émission jusqu'au contrôle final ({@link EmbeddingSession#finish}), sur une copie
 * de travail en mémoire, jetée ensuite. F est écrit aux positions de la clé active de l'établissement, celles d'une vraie
 * émission ; le destinataire, S et W sont tirés au hasard. Rien n'est signé, ni écrit sur le disque ou en base.</p>
 *
 * <p>Un essai interrompu n'est pas une preuve : {@link ProcessingTimeoutException} sort telle quelle (503).</p>
 */
final class MarkingTrial {

    /** Essai en échec : l'image ne peut pas être marquée. */
    static final String IMPOSSIBLE = "marquage_impossible";

    /** Masque proposé, ou motif « non marquable ». */
    record Proposal(RoniProfile profile, String reason) {
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private MarkingTrial() {
    }

    /**
     * À appeler dans une place de calcul.
     *
     * @throws ProcessingTimeoutException délai de calcul dépassé
     */
    static Proposal propose(PixelImage image, CryptoService crypto, int kid) {
        ProcessingQueue.checkpoint();
        EmbeddingSession session;
        try {
            session = EmbeddingSession.open(image);
        } catch (EmbeddingException e) {
            return new Proposal(null, switch (e.reason()) {
                case TOO_FEW_RONI_BLOCKS, GUARD_VIOLATION -> "capacite_insuffisante";
                case ROI_TOO_SMALL -> "roi_insuffisante";
                case BURNED_IN_ANNOTATION -> "annotation_incrustee";
                case OVERLAY_PRESENT -> "overlay_present";
                default -> throw e;
            });
        }
        ProcessingQueue.checkpoint();
        try {
            mark(session, crypto, kid);
        } catch (EmbeddingException e) {
            return switch (e.reason()) {
                case EMBEDDING_RANGE_UNSUPPORTED, F_DEVIATION_EXCEEDED, FINAL_CHECK_FAILED -> new Proposal(null, IMPOSSIBLE);
                default -> throw e;
            };
        }
        ProcessingQueue.checkpoint();
        return new Proposal(session.profile(), null);
    }

    private static void mark(EmbeddingSession session, CryptoService crypto, int kid) {
        FingerprintService fingerprint = FingerprintService.forKid(crypto, kid);
        fingerprint.embed(session.fChannel(), session.maskDigest(),
                fingerprint.prepare(random(16), random(16), UUID.randomUUID().toString()));
        session.writeS(random(EmbeddingProfile.S_BYTES));
        session.writeW(random(EmbeddingProfile.W_BYTES));
        ProcessingQueue.checkpoint();
        session.finish();
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }
}
