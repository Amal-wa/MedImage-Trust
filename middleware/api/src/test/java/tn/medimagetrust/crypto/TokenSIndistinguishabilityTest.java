package tn.medimagetrust.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Locale;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Indistinguabilité du jeton S (SEC-D01, dossier §4.2) : sans la clé, les 64 octets d'un jeton ne se distinguent pas
 * de 64 octets aléatoires.
 *
 * <p>Protocole : 10 000 jetons dans le cas le plus défavorable (même référence, même émission, même émetteur, même kid :
 * seul le nonce varie), 10 000 S aléatoires tirés d'une graine fixe. Pour chacune des 64 positions d'octet :</p>
 * <ol>
 *   <li>la position n'est jamais constante ;</li>
 *   <li>χ² d'adéquation des jetons à la loi uniforme sur 256 valeurs (255 degrés de liberté) ;</li>
 *   <li>χ² d'homogénéité entre jetons et S aléatoires (tableau 2 × 256, 255 degrés de liberté).</li>
 * </ol>
 * <p>Seuil : risque global α = 10⁻⁶ par famille de tests, réparti sur les 64 positions (Bonferroni), soit
 * α/64 = 1,5625 × 10⁻⁸ par position ; quantile du χ² à 255 degrés de liberté par l'approximation de Wilson-Hilferty,
 * environ 400. Les nonces viennent de {@code SecureRandom} (non reproductibles) : la probabilité d'un faux échec reste
 * inférieure à 2 × 10⁻⁶. Le test du test vérifie que ce seuil détecte l'ancien format (premier octet constant) et un
 * biais faible (un octet tiré parmi 192 valeurs).</p>
 */
class TokenSIndistinguishabilityTest {
    private static final int SAMPLES = 10_000;
    private static final int POSITIONS = CryptoService.TOKEN_SEALED_BYTES;
    private static final int DEGREES = 255;
    private static final double ALPHA = 1e-6;
    private static final long TEST_SEED_RANDOM_S = 0x52414E44L;

    /** Queue supérieure de la loi normale, développement asymptotique (précis à 10⁻⁴ près en relatif pour z ≥ 4). */
    static double normalUpperTail(double z) {
        double z2 = z * z;
        double phi = Math.exp(-z2 / 2) / Math.sqrt(2 * Math.PI);
        return phi / z * (1 - 1 / z2 + 3 / (z2 * z2) - 15 / (z2 * z2 * z2) + 105 / (z2 * z2 * z2 * z2));
    }

    /** Quantile supérieur de la loi normale pour une probabilité p ≤ 10⁻⁵, par dichotomie. */
    static double normalQuantile(double p) {
        double lo = 4;
        double hi = 10;
        for (int i = 0; i < 200; i++) {
            double mid = (lo + hi) / 2;
            if (normalUpperTail(mid) > p) lo = mid; else hi = mid;
        }
        return (lo + hi) / 2;
    }

    /** Quantile supérieur du χ² à k degrés de liberté (Wilson-Hilferty). */
    static double chiSquareCritical(int k, double p) {
        double z = normalQuantile(p);
        double a = 2.0 / (9 * k);
        return k * Math.pow(1 - a + z * Math.sqrt(a), 3);
    }

    static double threshold() {
        return chiSquareCritical(DEGREES, ALPHA / POSITIONS);
    }

    /** Effectifs par valeur d'octet, pour chaque position. */
    static int[][] counts(byte[][] samples) {
        int[][] c = new int[POSITIONS][256];
        for (byte[] s : samples) {
            for (int i = 0; i < POSITIONS; i++) c[i][s[i] & 0xFF]++;
        }
        return c;
    }

    static double chiSquareUniform(int[] counts, int n) {
        double expected = n / 256.0;
        double chi = 0;
        for (int v : counts) chi += (v - expected) * (v - expected) / expected;
        return chi;
    }

    /** χ² d'homogénéité de deux échantillons de même taille : Σ (a − b)² / (a + b). */
    static double chiSquareHomogeneity(int[] a, int[] b) {
        double chi = 0;
        for (int v = 0; v < 256; v++) {
            int sum = a[v] + b[v];
            if (sum > 0) chi += (double) (a[v] - b[v]) * (a[v] - b[v]) / sum;
        }
        return chi;
    }

    static byte[][] tokens() {
        InMemoryKeyProvider keys = new InMemoryKeyProvider();
        keys.registerNewKek(1);
        CryptoService crypto = new CryptoService(keys);
        byte[] emission = new byte[16];
        byte[] reference = new byte[16];
        byte[][] t = new byte[SAMPLES][];
        for (int i = 0; i < SAMPLES; i++) {
            t[i] = crypto.sealTokenS(1, CryptoService.TOKEN_FORMAT_VERSION, emission, 7, reference);
        }
        return t;
    }

    static byte[][] randomS(long seed) {
        Random rnd = new Random(seed);
        byte[][] r = new byte[SAMPLES][POSITIONS];
        for (byte[] s : r) rnd.nextBytes(s);
        return r;
    }

    @Test
    @DisplayName("10 000 jetons : aucune position constante, χ² par position sous le seuil (uniforme et face à des S aléatoires)")
    void tokensAreIndistinguishableFromRandomS() {
        double threshold = threshold();
        int[][] tok = counts(tokens());
        int[][] rnd = counts(randomS(TEST_SEED_RANDOM_S));
        double maxUniform = 0;
        double maxHomogeneity = 0;
        int worstUniform = -1;
        int worstHomogeneity = -1;
        for (int i = 0; i < POSITIONS; i++) {
            int distinct = 0;
            for (int v : tok[i]) if (v > 0) distinct++;
            assertTrue(distinct > 1, "position constante");
            double u = chiSquareUniform(tok[i], SAMPLES);
            double h = chiSquareHomogeneity(tok[i], rnd[i]);
            if (u > maxUniform) { maxUniform = u; worstUniform = i; }
            if (h > maxHomogeneity) { maxHomogeneity = h; worstHomogeneity = i; }
            assertTrue(u < threshold, "χ² d'adéquation au-delà du seuil à une position");
            assertTrue(h < threshold, "χ² d'homogénéité au-delà du seuil à une position");
        }
        System.out.printf(Locale.ROOT, "[MESURE] jeton S : seuil χ²(255) = %.1f ; max adéquation %.1f (position %d) ; "
                + "max homogénéité %.1f (position %d)%n", threshold, maxUniform, worstUniform, maxHomogeneity,
                worstHomogeneity);
    }

    @Test
    @DisplayName("Test du test : seuil d'environ 400, qui détecte l'ancien format et un biais faible")
    void thresholdDetectsDistinguishableFormats() {
        double threshold = threshold();
        assertTrue(threshold > 395 && threshold < 406, "seuil inattendu");

        // Ancien format (prompt 10) : premier octet en clair, constant à 0x01.
        byte[][] old = randomS(TEST_SEED_RANDOM_S + 1);
        for (byte[] s : old) s[0] = 0x01;
        int[][] oldCounts = counts(old);
        int[] distinct = new int[1];
        for (int v : oldCounts[0]) if (v > 0) distinct[0]++;
        assertEquals(1, distinct[0]);
        assertTrue(chiSquareUniform(oldCounts[0], SAMPLES) > threshold);

        // Biais faible : un octet tiré parmi 192 valeurs seulement (χ² attendu ≈ 3 300).
        Random r = new Random(TEST_SEED_RANDOM_S + 2);
        byte[][] biased = randomS(TEST_SEED_RANDOM_S + 3);
        for (byte[] s : biased) s[5] = (byte) r.nextInt(192);
        int[][] biasedCounts = counts(biased);
        int[][] reference = counts(randomS(TEST_SEED_RANDOM_S));
        assertTrue(chiSquareUniform(biasedCounts[5], SAMPLES) > threshold);
        assertTrue(chiSquareHomogeneity(biasedCounts[5], reference[5]) > threshold);

        // Deux séries aléatoires indépendantes restent sous le seuil (graines fixes).
        int[][] other = counts(randomS(TEST_SEED_RANDOM_S + 4));
        for (int i = 0; i < POSITIONS; i++) {
            assertTrue(chiSquareHomogeneity(other[i], reference[i]) < threshold);
        }
    }
}
