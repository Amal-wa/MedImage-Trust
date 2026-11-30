package tn.medimagetrust.embedding;

import java.util.Random;

/** Pont de test : marque un fantôme avec un W fourni par l'appelant (utilisé par le test de chaîne de watermark). */
public final class PipelineSupport {
    private PipelineSupport() {}

    /** Calcule W à partir des trois condensats de la session. */
    @FunctionalInterface
    public interface WSigner {
        byte[] sign(byte[] roiDigest, byte[] maskDigest, byte[] sDigest);
    }

    public record Marked(PixelImage original, PixelImage marked, int effectiveBits) {}

    public static PixelImage normalImage() {
        return Phantoms.normal().image();
    }

    /** Même séquence que Markings.markRandom : F, S, condensats, W, contrôle final. */
    public static Marked mark(PixelImage original, byte[] s, long seed, WSigner signer) {
        Random rnd = new Random(seed);
        EmbeddingSession session = EmbeddingSession.open(original);
        Markings.writeF(session, rnd);
        session.writeS(s);
        byte[] roi = session.roiDigest();
        byte[] mask = session.maskDigest();
        byte[] sd = session.sDigest();
        session.writeW(signer.sign(roi, mask, sd));
        EmbeddingResult result = session.finish();
        return new Marked(original, result.image(), session.effectiveBits());
    }
}