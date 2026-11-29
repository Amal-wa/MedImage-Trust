package tn.medimagetrust.embedding;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * Profil 4 (prompt 11) : décision de la RONI par blocs, masque stable (SEC-M01), remplissage exclu sans refus.
 *
 * <p>Stabilité vérifiée de deux façons : le masque recalculé sur la copie avec le seuil et la coupe de l'original
 * ({@link RoniDetector#profileAt}) est <em>identique</em> à celui de l'original, et il figure parmi les candidats du
 * vérificateur ({@link RoniDetector#candidates}).</p>
 */
@Tag("SEC-M01")
@DisplayName("Profil 4 : masque stable, cas limites de marge, remplissage")
class ProfileFourTest {
    private static final long TEST_SEED_P4 = 0x50524F46L;
    private static final int MARKINGS = 20;

    private static Phantoms.Phantom build(Phantoms.Spec spec) {
        return Phantoms.build(spec, TEST_SEED_P4);
    }

    /** Fond bruité dont des pixels dépassent le seuil (refusé au profil 3 par la garde pixel par pixel). */
    static Phantoms.Phantom noisyBackgroundNearThreshold() {
        return build(new Phantoms.Spec(512, 512, 12, Photometric.MONOCHROME2, 300, 1800, 3600, 200, 256, 256, 150,
                190));
    }

    /** 20 marquages aléatoires (graine fixe) : masque identique avec les paramètres d'origine, et dans les candidats. */
    static void assertStable(PixelImage original, String name) {
        Random rnd = new Random(TEST_SEED_P4 ^ name.hashCode());
        for (int i = 0; i < MARKINGS; i++) {
            Markings.Marking m = Markings.markRandom(original, rnd);
            RoniProfile p = m.profile();
            int registry = m.result().effectiveBits();
            RoniProfile again = RoniDetector.profileAt(m.marked(), p.threshold(), p.cutIndex(), registry);
            assertTrue(again.sameMask(p), name + " : masque recalculé différent, marquage " + i);
            assertTrue(RoniDetector.candidates(m.marked(), registry).stream().anyMatch(c -> c.sameMask(p)),
                    name + " : masque absent des candidats, marquage " + i);
        }
    }

    /** Aucun pixel de la RONI à moins de 8 px d'un pixel du corps (§4.1). */
    static void assertRoniAvoidsBody(Phantoms.Phantom ph, RoniProfile p) {
        int rows = p.rows();
        int cols = p.cols();
        int m = EmbeddingProfile.EROSION_PX;
        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < cols; c++) {
                if (!p.inRoni(r, c)) continue;
                for (int dr = -m; dr <= m; dr++) {
                    for (int dc = -m; dc <= m; dc++) {
                        int rr = r + dr;
                        int cc = c + dc;
                        if (rr >= 0 && rr < rows && cc >= 0 && cc < cols) {
                            assertFalse(ph.body()[rr * cols + cc], "pixel de la RONI à moins de 8 px du corps");
                        }
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- stabilité

    @Test
    @DisplayName("Fantômes (normal, fond clair, fond à 0, 8 bits) : 20 marquages, masque identique dans 100 % des cas")
    void maskIsIdenticalOnPhantoms() {
        assertStable(Phantoms.normal().image(), "normal");
        assertStable(Phantoms.lightBackground().image(), "fond clair");
        assertStable(Phantoms.zeroBackground().image(), "fond à 0");
        assertStable(Phantoms.normal8().image(), "normal 8 bits");
        assertStable(Phantoms.lightBackground8().image(), "fond clair 8 bits");
        assertStable(Phantoms.zeroBackground8().image(), "fond à 0, 8 bits");
    }

    @Test
    @DisplayName("Fond bruité près du seuil : accepté (pixels du fond au-delà du seuil), RONI à 8 px du corps, masque stable")
    void noisyBackgroundNearThresholdIsMarkableAndStable() {
        Phantoms.Phantom ph = noisyBackgroundNearThreshold();
        RoniProfile p = RoniDetector.detect(ph.image());
        assertTrue(p.roniBlockCount() >= EmbeddingProfile.MIN_RONI_BLOCKS);
        int h = p.cutIndex() / EmbeddingProfile.BLOCK_CUT_COUNT;
        assertTrue(h >= 1, "coupe de premier plan au-delà du seuil attendue");
        boolean aboveThreshold = false;
        for (int i = 0; i < ph.image().pixelCount() && !aboveThreshold; i++) {
            aboveThreshold = p.inRoni(i) && (ph.image().pixel(i) >> EmbeddingProfile.Q_SHIFT) > p.threshold();
        }
        assertTrue(aboveThreshold, "le fond doit contenir des pixels au-delà du seuil");
        assertRoniAvoidsBody(ph, p);
        assertStable(ph.image(), "fond bruité");
    }

    // ---------------------------------------------------------------------------------------------- cas limite

    /**
     * Fantôme normal où deux plages de blocs du fond sont constantes : distance au seuil {@code d = 128} (dans la bande
     * de la coupe 0) et {@code d = 512} (au-delà de la coupe 1 + ε), pour le seuil d'Otsu de l'image de base, imposé
     * ensuite (l'Otsu bougerait avec les plages, sur le plateau entre les deux classes). Un bloc du fond porte en plus
     * un pixel au niveau {@code q = T} : la coupe de premier plan {@code h = 0} est impossible (bande de pixels
     * occupée), et ce sont les coupes de marge des blocs qui décident, à {@code h = 1}.
     */
    record Margin(PixelImage image, int threshold, List<Integer> inBand, List<Integer> aboveCut) {}

    static Margin marginPhantom() {
        PixelImage base = Phantoms.normal().image();
        int cols = base.cols();
        int blockCols = cols / 8;
        List<Integer> inBand = new ArrayList<>();
        List<Integer> aboveCut = new ArrayList<>();
        for (int bc = 4; bc < 12; bc++) {
            inBand.add(4 * blockCols + bc);
            aboveCut.add(8 * blockCols + bc);
        }
        int t = RoniDetector.otsuThreshold(base);
        int[] px = new int[base.pixelCount()];
        for (int i = 0; i < px.length; i++) px[i] = base.pixel(i);
        fill(px, cols, inBand, 4 * (t + 1) - 2);   // d = 64 × 2 = 128
        fill(px, cols, aboveCut, 4 * (t + 1) - 8); // d = 64 × 8 = 512
        px[(12 * 8) * cols + 6 * 8] = 4 * t + 1;      // un pixel à q = T dans un bloc du fond
        return new Margin(PixelImage.fromInts(base.rows(), cols, 12, base.photometric(), px, false, false), t, inBand,
                aboveCut);
    }

    private static void fill(int[] px, int cols, List<Integer> blocks, int value) {
        int blockCols = cols / 8;
        for (int b : blocks) {
            int top = (b / blockCols) * 8;
            int left = (b % blockCols) * 8;
            for (int r = 0; r < 8; r++) {
                for (int c = 0; c < 8; c++) px[(top + r) * cols + left + c] = value;
            }
        }
    }

    /** Marquage à la main sur les partitions d'un profil donné (mêmes codecs que la session, sans la session). */
    static PixelImage markOn(PixelImage img, RoniProfile profile, Random rnd) {
        Partitions parts = Partitions.of(profile);
        char[] work = img.pixels();
        double delta = EmbeddingProfile.qimDelta(img.effectiveBits());
        int bound = EmbeddingProfile.maxFDeviation(img.effectiveBits());
        boolean signed = false;
        for (int k : Markings.pickFIndices(parts.fClassSize(), EmbeddingProfile.F_USED_BLOCKS, rnd)) {
            int b = parts.fBlock(k);
            int top = parts.blockTop(b);
            int left = parts.blockLeft(b);
            int[] block = QimBlockCodec.writeBlock(QimBlockCodec.getBlock(work, signed, img.cols(), top, left),
                    Markings.randomBits(rnd), Markings.randomDither(rnd, delta), delta, bound);
            for (int v : block) {
                if (v < 0 || v > img.maxValue()) signed = true;
            }
            QimBlockCodec.putBlock(work, signed, img.cols(), top, left, block);
        }
        LsbChannel lsb = new LsbChannel(work, parts, true);
        lsb.writeS(Markings.randomBytes(64, rnd));
        lsb.writeW(Markings.randomBytes(208, rnd));
        return img.withPixels(work, signed);
    }

    @Test
    @DisplayName("Blocs juste à la marge : bande de la coupe 0 occupée → coupe 1 ; mêmes blocs inclus et exclus sur la copie")
    void blocksAtTheMarginAreDecidedIdentically() {
        Margin m = marginPhantom();
        RoniProfile p = RoniDetector.detectAtThreshold(m.image(), m.threshold());
        assertEquals(1 * EmbeddingProfile.BLOCK_CUT_COUNT + 1, p.cutIndex(),
                "coupe de premier plan h = 1 ; bande de la coupe de marge 0 occupée → j = 1");
        for (int b : m.inBand()) assertFalse(p.blockInRoni(b), "bloc de la bande inclus");
        for (int b : m.aboveCut()) assertTrue(p.blockInRoni(b), "bloc au-delà de la coupe exclu");
        Random rnd = new Random(TEST_SEED_P4);
        for (int i = 0; i < MARKINGS; i++) {
            PixelImage marked = markOn(m.image(), p, rnd);
            RoniProfile again = RoniDetector.profileAt(marked, p.threshold(), p.cutIndex(), m.image().effectiveBits());
            assertTrue(again.sameMask(p), "masque recalculé différent, marquage " + i);
            for (int b : m.inBand()) assertFalse(again.blockInRoni(b));
            for (int b : m.aboveCut()) assertTrue(again.blockInRoni(b));
        }
    }

    @Test
    @DisplayName("Bande de blocs : vide hors de [C_j − ε, C_j + ε), occupée dedans")
    void blockBandBoundaries() {
        long eps = EmbeddingProfile.BLOCK_SUM_DRIFT;
        long c0 = EmbeddingProfile.blockCut(0);
        assertTrue(RoniDetector.blockBandEmpty(new long[] {c0 - eps - 1, c0 + eps, 10_000}, 0));
        assertFalse(RoniDetector.blockBandEmpty(new long[] {c0 - eps}, 0));
        assertFalse(RoniDetector.blockBandEmpty(new long[] {c0 + eps - 1}, 0));
    }

    // ---------------------------------------------------------------------------------------------- remplissage

    /** Disque de remplissage autour du champ (style scanner GE) : valeur 0 hors d'un cercle de rayon 240. */
    static PixelImage paddedFieldOfView(boolean range) {
        int n = 512;
        Phantoms.Phantom ph = build(new Phantoms.Spec(n, n, 12, Photometric.MONOCHROME2, 300, 20, 2000, 200, 256, 256,
                110, 140));
        int[] px = new int[n * n];
        Random rnd = new Random(TEST_SEED_P4);
        for (int r = 0; r < n; r++) {
            for (int c = 0; c < n; c++) {
                double dr = r - 255.5;
                double dc = c - 255.5;
                boolean outside = dr * dr + dc * dc > 240.0 * 240.0;
                px[r * n + c] = outside ? (range ? rnd.nextInt(11) : 0) : ph.image().pixel(r * n + c);
            }
        }
        PixelImage img = PixelImage.fromInts(n, n, 12, Photometric.MONOCHROME2, px, false, false);
        return range ? img.withPixelPaddingRange(10, 0) : img.withPixelPaddingValue(0);
    }

    private static void assertPaddingRespected(PixelImage img) {
        Markings.Marking m = Markings.markRandom(img, new Random(TEST_SEED_P4));
        RoniProfile p = m.profile();
        assertTrue(p.roniBlockCount() >= EmbeddingProfile.MIN_RONI_BLOCKS);
        int blockCols = img.cols() / 8;
        for (int i = 0; i < img.pixelCount(); i++) {
            if (img.isPadding(img.pixel(i))) {
                assertFalse(p.inRoni(i), "pixel de remplissage dans la RONI");
                assertEquals(img.pixel(i), m.marked().pixel(i), "pixel de remplissage modifié");
                int r = i / img.cols();
                int c = i % img.cols();
                if (r / 8 < img.rows() / 8 && c / 8 < blockCols) {
                    assertFalse(p.blockInRoni((r / 8) * blockCols + c / 8), "bloc de remplissage dans la RONI");
                }
            } else if (p.inRoni(i)) {
                assertFalse(img.isPadding(m.marked().pixel(i)), "valeur de remplissage produite");
            }
        }
        assertStable(img, "remplissage");
    }

    @Test
    @DisplayName("Remplissage autour du champ (valeur unique) : pixels intacts, blocs exclus, marquage réussi")
    void paddedFieldOfViewIsMarkable() {
        assertPaddingRespected(paddedFieldOfView(false));
    }

    @Test
    @DisplayName("Plage de remplissage [0, 10] (PixelPaddingRangeLimit) : pixels intacts, blocs exclus, marquage réussi")
    void paddingRangeIsMarkable() {
        PixelImage img = paddedFieldOfView(true);
        assertEquals(10, img.pixelPaddingValue().getAsInt());
        assertEquals(0, img.pixelPaddingRangeLimit().getAsInt());
        assertPaddingRespected(img);
    }

    /**
     * Valeur de remplissage au milieu du fond marqué : fond constant à 500, remplissage 510 dans les coins. La couche
     * F atteindrait 510 sans l'écartement : aucune valeur de remplissage ne doit apparaître dans la RONI.
     */
    static PixelImage paddingInsideMarkedRange() {
        PixelImage base = build(new Phantoms.Spec(512, 512, 12, Photometric.MONOCHROME2, 500, 0, 2500, 200, 256, 256,
                150, 190)).image();
        int[] px = new int[base.pixelCount()];
        for (int i = 0; i < px.length; i++) {
            int r = i / 512;
            int c = i % 512;
            px[i] = (r < 16 && c < 16) ? 510 : base.pixel(i);
        }
        return PixelImage.fromInts(512, 512, 12, Photometric.MONOCHROME2, px, false, false).withPixelPaddingValue(510);
    }

    @Test
    @DisplayName("Écartement du remplissage dans F : 20 marquages, aucune valeur 510 produite dans la RONI")
    void fNeverProducesPaddingValues() {
        PixelImage img = paddingInsideMarkedRange();
        Random rnd = new Random(TEST_SEED_P4 + 7);
        for (int i = 0; i < MARKINGS; i++) {
            Markings.Marking m = Markings.markRandom(img, rnd);
            for (int k = 0; k < img.pixelCount(); k++) {
                if (m.profile().inRoni(k)) assertTrue(m.marked().pixel(k) != 510, "valeur de remplissage produite");
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- contrôle final

    @Test
    @DisplayName("Contrôle final : dérive de la somme d'un bloc au-delà de ε → BLOCK_SUM_DRIFT")
    void blockSumDriftIsRefused() {
        PixelImage img = Phantoms.normal().image();
        Random rnd = new Random(TEST_SEED_P4 + 11);
        EmbeddingSession s = EmbeddingSession.open(img);
        Markings.FWrites f = Markings.writeF(s, rnd);
        s.writeS(Markings.randomBytes(EmbeddingProfile.S_BYTES, rnd));
        s.writeW(Markings.randomBytes(EmbeddingProfile.W_BYTES, rnd));
        int block = s.partitions().fBlock(f.indices()[0]);
        int top = s.partitions().blockTop(block);
        int left = s.partitions().blockLeft(block);
        // Deux pixels déplacés presque de l'écart F autorisé (Δ(B_eff) − 2, 94 en B_eff = 11) : somme déplacée de près de
        // 190 > ε = 96, sans dépasser l'écart par pixel.
        int amount = EmbeddingProfile.maxFDeviation(s.effectiveBits()) - 2;
        for (int k = 0; k < 2; k++) {
            int idx = (top + k) * img.cols() + left;
            s.injectFault(idx, img.pixel(idx) + amount);
        }
        EmbeddingException e = assertThrows(EmbeddingException.class, s::finish);
        assertEquals(EmbeddingException.FinalCheck.BLOCK_SUM_DRIFT, e.finalCheck().orElseThrow());
    }

    @Test
    @DisplayName("Contrôle final : valeur de remplissage écrite dans la RONI → PADDING_PRODUCED")
    void paddingProducedIsRefused() {
        PixelImage img = paddingInsideMarkedRange();
        Random rnd = new Random(TEST_SEED_P4 + 13);
        EmbeddingSession s = EmbeddingSession.open(img);
        Markings.FWrites f = Markings.writeF(s, rnd);
        s.writeS(Markings.randomBytes(EmbeddingProfile.S_BYTES, rnd));
        s.writeW(Markings.randomBytes(EmbeddingProfile.W_BYTES, rnd));
        int block = s.partitions().fBlock(f.indices()[0]);
        int idx = s.partitions().blockTop(block) * img.cols() + s.partitions().blockLeft(block);
        s.injectFault(idx, 510);
        EmbeddingException e = assertThrows(EmbeddingException.class, s::finish);
        assertEquals(EmbeddingException.FinalCheck.PADDING_PRODUCED, e.finalCheck().orElseThrow());
    }
}
