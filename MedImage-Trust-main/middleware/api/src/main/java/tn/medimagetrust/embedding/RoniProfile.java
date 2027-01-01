package tn.medimagetrust.embedding;

import java.util.Arrays;

import static tn.medimagetrust.embedding.EmbeddingException.Reason.INVALID_INPUT;

/**
 * Résultat immuable de la détection de la RONI (profil d'incorporation v2).
 *
 * <p>Contient le seuil {@code T}, la polarité du fond, la liste ordonnée (raster) des indices de blocs 8 × 8 de la
 * RONI et le masque binaire par pixel (pixels des blocs de la RONI). L'indice d'un bloc est
 * {@code blockRow × blockCols + blockCol}, avec {@code blockCols = cols / 8} (blocs complets seulement). La ROI est le
 * complément exact de ce masque.</p>
 */
public final class RoniProfile {
    private final int rows;
    private final int cols;
    private final int threshold;
    private final BackgroundPolarity polarity;
    private final int cutIndex;
    private final int[] roniBlocks;
    /**
     * Masque d'un bit par bloc complet (profil 4) : la RONI est une union de blocs 8 × 8 alignés, le masque par pixel
     * s'en déduit. Mémoire : 1/64 de l'ancien masque par pixel (70 Kio à 36 Mpx au lieu de 4,3 Mio).
     */
    private final long[] blockBits;
    private final int blockCols;
    private final int blockRows;
    private final int roniPixelCount;

    RoniProfile(int rows, int cols, int threshold, BackgroundPolarity polarity, int[] roniBlocks) {
        this(rows, cols, threshold, polarity, -1, roniBlocks);
    }

    /**
     * @param cutIndex indice de la coupe de marge retenue ({@link EmbeddingProfile#blockCut(int)}), −1 si sans objet
     */
    RoniProfile(int rows, int cols, int threshold, BackgroundPolarity polarity, int cutIndex, int[] roniBlocks) {
        this(rows, cols, threshold, polarity, cutIndex, roniBlocks, roniBlocks.length);
    }

    /** Les {@code count} premiers blocs de {@code roniBlocks} seulement (tampon réutilisé par l'appelant). */
    RoniProfile(int rows, int cols, int threshold, BackgroundPolarity polarity, int cutIndex, int[] roniBlocks,
                int count) {
        this.rows = rows;
        this.cols = cols;
        this.threshold = threshold;
        this.polarity = polarity;
        this.cutIndex = cutIndex;
        this.roniBlocks = Arrays.copyOf(roniBlocks, count);
        this.blockCols = cols / EmbeddingProfile.BLOCK;
        this.blockRows = rows / EmbeddingProfile.BLOCK;
        this.blockBits = Bits.alloc(blockRows * blockCols);
        for (int b : this.roniBlocks) {
            Bits.set(blockBits, b);
        }
        this.roniPixelCount = this.roniBlocks.length * EmbeddingProfile.BLOCK_PIXELS;
    }

    /** Indice de la coupe de marge retenue à la détection, −1 pour un masque candidat ou construit à la main. */
    public int cutIndex() { return cutIndex; }

    /** Le bloc d'indice raster {@code block} est-il dans la RONI ? */
    boolean blockInRoni(int block) {
        return Bits.get(blockBits, block);
    }

    /** Version du profil qui a produit ce masque. */
    public int profileVersion() { return EmbeddingProfile.PROFILE_VERSION; }

    /** Lignes de l'image source. */
    public int rows() { return rows; }

    /** Colonnes de l'image source. */
    public int cols() { return cols; }

    /** Seuil d'Otsu {@code T} sur {@code q = pixel >> 2}. */
    public int threshold() { return threshold; }

    /** Polarité du fond. */
    public BackgroundPolarity polarity() { return polarity; }

    /** Nombre de lignes de blocs complets. */
    public int blockRows() { return rows / EmbeddingProfile.BLOCK; }

    /** Nombre de colonnes de blocs complets. */
    public int blockCols() { return cols / EmbeddingProfile.BLOCK; }

    /** Nombre de blocs de la RONI. */
    public int roniBlockCount() { return roniBlocks.length; }

    /** Indices des blocs de la RONI, en ordre raster (copie). */
    public int[] roniBlocks() { return roniBlocks.clone(); }

    int roniBlock(int i) { return roniBlocks[i]; }

    /** Nombre de pixels de la RONI. */
    public int roniPixelCount() { return roniPixelCount; }

    /** Nombre de pixels de la ROI (tout ce qui n'est pas RONI). */
    public int roiPixelCount() { return rows * cols - roniPixelCount; }

    /** Le pixel d'indice raster {@code index} est-il dans la RONI ? */
    public boolean inRoni(int index) {
        if (index < 0 || index >= rows * cols) {
            throw new EmbeddingException(INVALID_INPUT);
        }
        return inRoniUnchecked(index);
    }

    /** Le pixel ({@code row}, {@code col}) est-il dans la RONI ? */
    public boolean inRoni(int row, int col) {
        if (row < 0 || row >= rows || col < 0 || col >= cols) {
            throw new EmbeddingException(INVALID_INPUT);
        }
        return inRoniUnchecked(row * cols + col);
    }

    boolean inRoniUnchecked(int index) {
        int r = index / cols;
        int c = index - r * cols;
        int br = r >> 3;
        int bc = c >> 3;
        return br < blockRows && bc < blockCols && Bits.get(blockBits, br * blockCols + bc);
    }

    /**
     * Masque binaire par pixel, compacté 8 pixels par octet en ordre raster, bit de poids fort d'abord, dernier octet
     * complété par des zéros (encodage de {@code maskDigest}). Copie.
     */
    public byte[] packedMask() {
        byte[] out = new byte[(rows * cols + 7) / 8];
        packedMask(0, out);
        return out;
    }

    /**
     * Morceau de {@link #packedMask()} à partir du pixel {@code from} (multiple de 8), écrit au début de {@code out}.
     *
     * @return nombre d'octets écrits
     */
    int packedMask(int from, byte[] out) {
        int pixels = (int) Math.min((long) rows * cols - from, out.length * 8L);
        Arrays.fill(out, (byte) 0);
        for (int i = 0; i < pixels; i++) {
            if (inRoniUnchecked(from + i)) {
                out[i >>> 3] |= (byte) (0x80 >>> (i & 7));
            }
        }
        return (pixels + 7) / 8;
    }

    /** Même masque par bloc que {@code bits}, pour une image de mêmes dimensions. */
    boolean hasBits(long[] bits) {
        return Arrays.equals(blockBits, bits);
    }

    /** Même géométrie et même masque par pixel (le seuil et la polarité peuvent différer). */
    public boolean sameMask(RoniProfile other) {
        return other != null && rows == other.rows && cols == other.cols && Arrays.equals(blockBits, other.blockBits);
    }

    /** Aucune valeur de l'image n'est imprimée. */
    @Override
    public String toString() {
        return "RoniProfile[contenu masqué]";
    }
}
