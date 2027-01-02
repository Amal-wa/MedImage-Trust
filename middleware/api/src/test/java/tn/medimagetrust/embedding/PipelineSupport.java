package tn.medimagetrust.embedding;

import java.util.Random;

/** Pont de test : marque un fantôme avec un W fourni par l'appelant (utilisé par {@code tn.medimagetrust.pipeline.EmissionPipelineTest}). */
public final class PipelineSupport {
    private PipelineSupport() {}

    /** Calcule W à partir des trois condensats de la session. */
    @FunctionalInterface
    public interface WSigner {
        byte[] sign(byte[] roiDigest, byte[] maskDigest, byte[] sDigest);
    }

    /** Résultat d'émission : {@code profile} et {@code partitions} sont ceux de la session (pour le test de S). */
    public record Marked(PixelImage original, PixelImage marked, int effectiveBits, RoniProfile profile,
                         Partitions partitions) {}

    public static PixelImage normalImage() {
        return Phantoms.normal().image();
    }

    /** Plus grande image acceptée : 36 millions de pixels, 12 bits. */
    public static PixelImage largestImage() {
        return Phantoms.build(new Phantoms.Spec(6000, 6000, 12, Photometric.MONOCHROME2, 200, 40, 2000, 200, 3000, 3000, 1750, 2200),
                0x50455246L).image();
    }

    /** Zone trouvée, mais aucun marquage possible : fond à 0 en 16 bits. */
    public static PixelImage unmarkableImage() {
        return Phantoms.zeroBackground16().image();
    }

    /** Zone utile trop petite. */
    public static PixelImage tinyBodyImage() {
        return Phantoms.tinyBody().image();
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
        return new Marked(original, result.image(), session.effectiveBits(), session.profile(),
                session.partitions());
    }

    /** Copie de {@code m.marked()} dont la partition S est remplacée par {@code s} (64 octets). */
    public static PixelImage withS(Marked m, byte[] s) {
        return withS(m.marked(), m.partitions(), s);
    }

    /** Copie de {@code m.marked()} dont la partition W est remplacée par {@code w} (208 octets). */
    public static PixelImage withW(Marked m, byte[] w) {
        return withW(m.marked(), m.partitions(), w);
    }

    /** Copie de {@code m.marked()} où un pixel de la ROI change d'une unité (voir l'autre surcharge). */
    public static PixelImage withRoiPixelChanged(Marked m) {
        return withRoiPixelChanged(m.marked(), m.profile());
    }

    /** Copie de {@code img} dont la partition S (géométrie {@code p}) est remplacée par {@code s}. */
    public static PixelImage withS(PixelImage img, Partitions p, byte[] s) {
        char[] px = img.pixels();
        new LsbChannel(px, p, true).writeS(s);
        return copyWith(img, px);
    }

    /** Copie de {@code img} dont la partition W (géométrie {@code p}) est remplacée par {@code w}. */
    public static PixelImage withW(PixelImage img, Partitions p, byte[] w) {
        char[] px = img.pixels();
        new LsbChannel(px, p, true).writeW(w);
        return copyWith(img, px);
    }

    /**
     * Copie de {@code img} où un pixel de la ROI, loin du seuil du masque, change d'une unité : le masque ne bouge
     * pas, seul le condensat de ROI change.
     */
    public static PixelImage withRoiPixelChanged(PixelImage img, RoniProfile p) {
        char[] px = img.pixels();
        for (int i = 0; i < px.length; i++) {
            int v = img.pixel(i);
            if (!p.inRoni(i) && Math.abs(v - p.threshold()) > 4 && v > 0 && v < img.maxValue()) {
                px[i] = (char) (v - 1);
                return copyWith(img, px);
            }
        }
        throw new IllegalStateException("aucun pixel de ROI modifiable");
    }

    private static PixelImage copyWith(PixelImage img, char[] px) {
        if (img.signed() || img.pixelPaddingValue().isPresent()) {
            throw new IllegalStateException("fantôme non signé et sans remplissage attendu");
        }
        return new PixelImage(img.rows(), img.cols(), img.bitsStored(), img.photometric(), px,
                img.burnedInAnnotation(), img.overlayPresent());
    }
}
