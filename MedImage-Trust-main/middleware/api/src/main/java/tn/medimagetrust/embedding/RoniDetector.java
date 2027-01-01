package tn.medimagetrust.embedding;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Predicate;

import static tn.medimagetrust.embedding.EmbeddingException.Reason.BURNED_IN_ANNOTATION;
import static tn.medimagetrust.embedding.EmbeddingException.Reason.GUARD_VIOLATION;
import static tn.medimagetrust.embedding.EmbeddingException.Reason.INVALID_INPUT;
import static tn.medimagetrust.embedding.EmbeddingException.Reason.OVERLAY_PRESENT;
import static tn.medimagetrust.embedding.EmbeddingException.Reason.ROI_TOO_SMALL;
import static tn.medimagetrust.embedding.EmbeddingException.Reason.TOO_FEW_RONI_BLOCKS;

/**
 * Détection déterministe de la RONI, profil 4 (dossier §4.1 ; décision du prompt 11, voir api/docs/embedding.md,
 * « Algorithme (profil 4) » et « Stabilité du masque »).
 *
 * <p>Les décisions portent sur des blocs 8 × 8 complets alignés sur (0, 0) : la somme {@code S} de leurs 64 valeurs
 * décodées ({@link PixelImage#valueAt(int)}), que le marquage ne déplace que de {@link EmbeddingProfile#BLOCK_SUM_DRIFT}
 * au plus, et leurs niveaux {@code q = valeur >> 2} extrêmes. Le remplissage ({@code PixelPaddingValue}, ou la plage
 * jusqu'à {@code PixelPaddingRangeLimit}) n'est ni corps ni RONI.</p>
 * <ol>
 *   <li>seuil d'Otsu {@code T} sur l'histogramme des moyennes de blocs en niveaux de {@code q}
 *       ({@code floor(S / 256)}), blocs de remplissage exclus, sur toute la plage de {@code q} représentable ;</li>
 *   <li>distance d'un bloc au seuil, positive du côté du fond : {@code d = 256 (T + 1) − S} (fond sombre) ou
 *       {@code d = S − 256 (T + 1) + 1} (fond clair) ; bloc du côté du fond si {@code d ≥ 1} ;</li>
 *   <li>polarité : majorité des pixels du bord de l'image (égalité : fond sombre), comme au profil 3 ;</li>
 *   <li>fond connexe au bord de la grille (4-connexité, blocs de remplissage traversables), puis érosion d'un bloc
 *       (carré de 3 × 3 blocs, l'extérieur compte comme du fond) ;</li>
 *   <li>pixels de premier plan pour la coupe {@code h} : pixel hors remplissage du côté du corps à plus de
 *       {@code H_h = h × D_q} niveaux de {@code q} ({@link EmbeddingProfile#foregroundCut(int, int)}) ; un bloc qui a un
 *       pixel de premier plan dans son voisinage de 3 × 3 blocs (bandes incomplètes du bord comprises) est exclu ;</li>
 *   <li>blocs candidats : érodés, sans remplissage, sans premier plan voisin ;</li>
 *   <li>RONI = candidats de distance {@code d ≥ C_j} ({@link EmbeddingProfile#blockCut(int)}).</li>
 * </ol>
 * <p>L'émetteur retient la première coupe {@code (h, j)} dont les deux bandes d'incertitude sont vides (aucune distance
 * de candidat dans {@code [C_j − ε, C_j + ε)}, aucun pixel de la RONI à moins de {@code D_q} niveaux de la coupe de
 * premier plan) et dont la polarité ne peut pas basculer (écart entre pixels sombres et clairs du bord supérieur au
 * double des pixels du bord de la RONI à moins de {@code D_q} niveaux du seuil) ; le vérificateur essaie toutes les
 * coupes.</p>
 *
 * <p>Mémoire : une somme, deux niveaux extrêmes et un bit par bloc ; aucun tableau de la taille de l'image.</p>
 */
public final class RoniDetector {
    private RoniDetector() {}

    /** Capacité de la file du parcours : 2^20 entiers (4 Mio). */
    static final int QUEUE_CAPACITY = 1 << 20;

    /** Unité de somme d'un niveau de {@code q} : 64 pixels × 4 valeurs stockées. */
    private static final long Q_SUM = (long) EmbeddingProfile.BLOCK_PIXELS << EmbeddingProfile.Q_SHIFT;

    /**
     * Détecte la RONI d'une image à marquer et applique les refus du profil.
     *
     * @throws EmbeddingException {@code INVALID_INPUT}, {@code BURNED_IN_ANNOTATION}, {@code OVERLAY_PRESENT},
     *                            {@code TOO_FEW_RONI_BLOCKS}, {@code GUARD_VIOLATION} ou {@code ROI_TOO_SMALL}
     */
    public static RoniProfile detect(PixelImage image) {
        checkFlags(image);
        return detect(image, image.effectiveBits());
    }

    /**
     * Détection avec la profondeur effective {@code B_eff} de l'original, déjà calculée par l'émetteur
     * ({@link EmbeddingSession#open(PixelImage)}) : elle fixe la dérive {@code D_q} des pixels.
     */
    static RoniProfile detect(PixelImage image, int effectiveBits) {
        checkFlags(image);
        Blocks blocks = Blocks.of(image);
        return detect(image, blocks, otsuThreshold(image, blocks), effectiveBits);
    }

    /** Refus préalables : image absente, annotation incrustée, overlay. */
    static void checkFlags(PixelImage image) {
        if (image == null) {
            throw new EmbeddingException(INVALID_INPUT);
        }
        if (image.burnedInAnnotation()) {
            throw new EmbeddingException(BURNED_IN_ANNOTATION);
        }
        if (image.overlayPresent()) {
            throw new EmbeddingException(OVERLAY_PRESENT);
        }
    }

    /**
     * Détection à seuil imposé (tests des cas limites de marge, où l'Otsu bougerait avec l'image construite) ; mêmes
     * contrôles et mêmes refus que {@link #detect(PixelImage)}, hors annotation et overlay.
     */
    static RoniProfile detectAtThreshold(PixelImage image, int threshold) {
        return detect(image, Blocks.of(image), threshold, image.effectiveBits());
    }

    private static RoniProfile detect(PixelImage image, Blocks blocks, int threshold, int effectiveBits) {
        Base base = base(blocks, threshold);
        int dq = EmbeddingProfile.pixelQDrift(effectiveBits);
        long maxH = halfContrast(blocks, base, threshold);
        int bestCandidates = 0;
        for (int h = 0; h < EmbeddingProfile.FOREGROUND_CUT_COUNT; h++) {
            int cutH = EmbeddingProfile.foregroundCut(h, effectiveBits);
            if (h > 0 && cutH > maxH) {
                break; // politique de l'émetteur : la coupe de premier plan reste dans la moitié basse du contraste
            }
            Analysis a = analyse(blocks, base, threshold, cutH);
            bestCandidates = Math.max(bestCandidates, a.candidates.length);
            if (a.candidates.length < EmbeddingProfile.MIN_RONI_BLOCKS) {
                continue;
            }
            for (int j = 0; j < EmbeddingProfile.BLOCK_CUT_COUNT; j++) {
                if (!blockBandEmpty(a.distances, j)) {
                    continue;
                }
                int[] roni = a.roni(EmbeddingProfile.blockCut(j));
                if (roni.length < EmbeddingProfile.MIN_RONI_BLOCKS) {
                    break; // les coupes suivantes retirent encore plus de blocs
                }
                if (!pixelBandEmpty(blocks, roni, base.polarity, threshold, cutH, dq)
                        || !polarityStable(blocks, base, roni, threshold, dq)) {
                    continue; // une coupe j plus haute retire des blocs et peut vider les bandes
                }
                RoniProfile profile = new RoniProfile(image.rows(), image.cols(), threshold, base.polarity,
                        h * EmbeddingProfile.BLOCK_CUT_COUNT + j, roni);
                if (profile.roiPixelCount() < EmbeddingProfile.MIN_ROI_RATIO * image.pixelCount()) {
                    throw new EmbeddingException(ROI_TOO_SMALL);
                }
                return profile;
            }
        }
        throw new EmbeddingException(bestCandidates < EmbeddingProfile.MIN_RONI_BLOCKS
                ? TOO_FEW_RONI_BLOCKS : GUARD_VIOLATION);
    }

    /**
     * Masques candidats pour le vérificateur : seuils {@code T − 4 … T + 4} où {@code T} est l'Otsu de la copie,
     * essayés dans l'ordre {@code T, T−1, T+1, T−2, T+2, …}, et pour chacun toutes les coupes {@code (h, j)} dans
     * l'ordre croissant ; seuls les masques distincts sont gardés (premier rencontré). Aucun refus n'est appliqué, sauf
     * {@code INVALID_INPUT}.
     *
     * <p>Coût mémoire : un bit par bloc et les indices de blocs par masque distinct (au plus 9 × 8 × 4), soit jusqu'à
     * 650 Mio à 36 Mpx : sur un serveur, préférer {@link #anyCandidate}.</p>
     *
     * @param effectiveBits profondeur effective {@code B_eff} de l'émission, lue dans le registre (jamais calculée sur la
     *                      copie) : elle fixe les coupes de premier plan
     */
    public static List<RoniProfile> candidates(PixelImage marked, int effectiveBits) {
        List<RoniProfile> out = new ArrayList<>();
        anyCandidate(marked, effectiveBits, p -> {
            out.add(p);
            return false;
        });
        return List.copyOf(out);
    }

    /**
     * Présente à {@code visitor} les masques de {@link #candidates(PixelImage, int)}, dans le même ordre et chacun une
     * fois ; s'arrête et renvoie {@code true} dès qu'il renvoie {@code true}. Un seul masque complet en mémoire à la fois,
     * plus un bit par bloc et par masque déjà vu (20 Mio au plus à 36 Mpx).
     */
    public static boolean anyCandidate(PixelImage marked, int effectiveBits, Predicate<RoniProfile> visitor) {
        if (marked == null) {
            throw new EmbeddingException(INVALID_INPUT);
        }
        EmbeddingProfile.depthScale(effectiveBits);
        List<long[]> seen = new ArrayList<>();
        return forEachCandidate(marked, effectiveBits, bits -> {
            for (long[] other : seen) {
                if (Arrays.equals(other, bits)) {
                    return false;
                }
            }
            seen.add(bits.clone());
            return true;
        }, visitor);
    }

    /**
     * {@code true} si l'un des masques de {@link #candidates(PixelImage)} est celui de {@code original}. Même parcours,
     * aucun masque construit (contrôle final de la session).
     */
    static boolean candidatesContain(PixelImage marked, RoniProfile original, int effectiveBits) {
        return marked.rows() == original.rows() && marked.cols() == original.cols()
                && forEachCandidate(marked, effectiveBits, original::hasBits, p -> true);
    }

    /**
     * Parcours des candidats ; s'arrête et renvoie {@code true} dès que {@code visitor} renvoie {@code true}. Les tampons
     * servent aux 288 essais : {@code wanted} reçoit le masque d'un bit par bloc dans un tableau réutilisé, à copier pour
     * le garder ; le profil n'est construit que s'il répond {@code true}.
     */
    private static boolean forEachCandidate(PixelImage marked, int effectiveBits, Predicate<long[]> wanted,
                                            Predicate<RoniProfile> visitor) {
        Blocks blocks = Blocks.of(marked);
        int t0 = otsuThreshold(marked, blocks);
        int qMin = qOf(marked.storableMin());
        int qMax = qOf(marked.storableMax());
        Work work = new Work(blocks);
        int[] roni = new int[blocks.count()];
        long[] bits = Bits.alloc(blocks.count());
        for (int k = 0; k <= 2 * EmbeddingProfile.T_SEARCH; k++) {
            int t = t0 + offsetOf(k);
            if (t < qMin || t > qMax) {
                continue;
            }
            Base base = base(blocks, t);
            for (int h = 0; h < EmbeddingProfile.FOREGROUND_CUT_COUNT; h++) {
                int found = work.fill(blocks, base, t, EmbeddingProfile.foregroundCut(h, effectiveBits));
                for (int j = 0; j < EmbeddingProfile.BLOCK_CUT_COUNT; j++) {
                    int n = work.roni(found, EmbeddingProfile.blockCut(j), roni, bits);
                    if (wanted.test(bits) && visitor.test(new RoniProfile(marked.rows(), marked.cols(), t, base.polarity,
                            h * EmbeddingProfile.BLOCK_CUT_COUNT + j, roni, n))) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** Ordre des seuils essayés : 0, −1, +1, −2, +2, … */
    private static int offsetOf(int k) {
        return (k % 2 == 1) ? -((k + 1) / 2) : k / 2;
    }

    /** Niveau {@code q} d'une valeur : décalage arithmétique, négatif pour une valeur négative. */
    private static int qOf(int value) {
        return value >> EmbeddingProfile.Q_SHIFT;
    }

    // ---------------------------------------------------------------------------------------------- blocs

    /**
     * Statistiques de blocs d'une image, en un seul parcours.
     *
     * @param blockRows lignes de blocs complets
     * @param blockCols colonnes de blocs complets
     * @param sums      somme des 64 valeurs décodées de chaque bloc complet, ordre raster
     * @param padding   un bit par bloc complet : le bloc contient au moins un pixel de remplissage
     * @param extRows   lignes de la grille étendue (blocs incomplets du bord compris)
     * @param extCols   colonnes de la grille étendue
     * @param maxQ      plus grand {@code q} hors remplissage de chaque bloc de la grille étendue
     *                  ({@code Integer.MIN_VALUE} si aucun)
     * @param minQ      plus petit {@code q} hors remplissage ({@code Integer.MAX_VALUE} si aucun)
     * @param borderQ   niveau {@code q} de chaque pixel du bord de l'image (chacun une fois)
     * @param borderBlock bloc complet qui contient ce pixel du bord, −1 dans une bande incomplète
     */
    record Blocks(int blockRows, int blockCols, long[] sums, long[] padding, int extRows, int extCols, int[] maxQ,
                  int[] minQ, int[] borderQ, int[] borderBlock) {
        static Blocks of(PixelImage image) {
            int b = EmbeddingProfile.BLOCK;
            int rows = image.rows();
            int cols = image.cols();
            int blockRows = rows / b;
            int blockCols = cols / b;
            int extRows = (rows + b - 1) / b;
            int extCols = (cols + b - 1) / b;
            long[] sums = new long[blockRows * blockCols];
            long[] padding = Bits.alloc(blockRows * blockCols);
            int[] maxQ = new int[extRows * extCols];
            int[] minQ = new int[extRows * extCols];
            Arrays.fill(maxQ, Integer.MIN_VALUE);
            Arrays.fill(minQ, Integer.MAX_VALUE);
            boolean hasPadding = image.hasPadding();
            for (int r = 0; r < rows; r++) {
                int rowBase = r * cols;
                int br = r / b;
                boolean fullRow = br < blockRows;
                for (int c = 0; c < cols; c++) {
                    int v = image.valueAt(rowBase + c);
                    int bc = c / b;
                    boolean pad = hasPadding && image.isPadding(v);
                    if (fullRow && bc < blockCols) {
                        int block = br * blockCols + bc;
                        sums[block] += v;
                        if (pad) Bits.set(padding, block);
                    }
                    if (!pad) {
                        int e = br * extCols + bc;
                        int q = qOf(v);
                        if (q > maxQ[e]) maxQ[e] = q;
                        if (q < minQ[e]) minQ[e] = q;
                    }
                }
            }
            int[] border = borderIndices(rows, cols);
            int[] borderQ = new int[border.length];
            int[] borderBlock = new int[border.length];
            for (int i = 0; i < border.length; i++) {
                int r = border[i] / cols;
                int c = border[i] % cols;
                borderQ[i] = qOf(image.valueAt(border[i]));
                borderBlock[i] = (r / b < blockRows && c / b < blockCols) ? (r / b) * blockCols + c / b : -1;
            }
            return new Blocks(blockRows, blockCols, sums, padding, extRows, extCols, maxQ, minQ, borderQ,
                    borderBlock);
        }

        int count() { return sums.length; }

        boolean isPadding(int block) { return Bits.get(padding, block); }

        /** Indice dans la grille étendue du bloc complet {@code block}. */
        int ext(int block) { return (block / blockCols) * extCols + block % blockCols; }
    }

    /**
     * Seuil d'Otsu (niveau de {@code q}) sur l'histogramme des moyennes de blocs, du plus petit au plus grand
     * {@code q} représentable ; les blocs de remplissage n'y entrent pas.
     */
    static int otsuThreshold(PixelImage image) {
        return otsuThreshold(image, Blocks.of(image));
    }

    private static int otsuThreshold(PixelImage image, Blocks blocks) {
        int qMin = qOf(image.storableMin());
        long[] hist = new long[qOf(image.storableMax()) - qMin + 1];
        for (int k = 0; k < blocks.count(); k++) {
            if (!blocks.isPadding(k)) {
                hist[(int) Math.floorDiv(blocks.sums[k], Q_SUM) - qMin]++;
            }
        }
        return Otsu.threshold(hist) + qMin;
    }

    /** Distance signée d'un bloc au seuil, positive du côté du fond (unités de somme de bloc). */
    static long distance(long sum, int threshold, BackgroundPolarity polarity) {
        long limit = Q_SUM * (threshold + 1L);
        return polarity == BackgroundPolarity.DARK ? limit - sum : sum - limit + 1;
    }

    /**
     * Polarité (et compteurs de pixels sombres et clairs du bord) et fond connexe érodé pour un seuil, indépendants de
     * la coupe de premier plan.
     */
    private record Base(BackgroundPolarity polarity, long dark, long light, long[] eroded) {}

    private static Base base(Blocks blocks, int threshold) {
        int rows = blocks.blockRows();
        int cols = blocks.blockCols();
        int n = blocks.count();
        long dark = 0;
        for (int q : blocks.borderQ()) {
            if (q <= threshold) dark++;
        }
        long light = blocks.borderQ().length - dark;
        BackgroundPolarity polarity = dark >= light ? BackgroundPolarity.DARK : BackgroundPolarity.LIGHT;
        if (n == 0) {
            return new Base(polarity, dark, light, new long[0]);
        }
        // Classe de chaque bloc pour le parcours : 0 = fond ou remplissage (traversable), 4 = côté du corps
        // (q = 1 > 0 au seuil 0, fond sombre).
        char[] cls = new char[n];
        for (int k = 0; k < n; k++) {
            boolean background = blocks.isPadding(k) || distance(blocks.sums[k], threshold, polarity) >= 1;
            cls[k] = background ? (char) 0 : (char) 4;
        }
        long[] mask = borderConnectedBackground(cls, false, rows, cols, 0, BackgroundPolarity.DARK, QUEUE_CAPACITY);
        erodeInPlace(mask, rows, cols, EmbeddingProfile.EROSION_BLOCKS);
        return new Base(polarity, dark, light, mask);
    }

    /**
     * Candidats pour une coupe de premier plan et leurs distances au seuil.
     */
    private record Analysis(int[] candidates, long[] distances) {
        /** Candidats de distance {@code d ≥ cut}, en ordre raster. */
        int[] roni(long cut) {
            int[] out = new int[candidates.length];
            int n = 0;
            for (int i = 0; i < candidates.length; i++) {
                if (distances[i] >= cut) out[n++] = candidates[i];
            }
            return n == out.length ? out : Arrays.copyOf(out, n);
        }
    }

    private static Analysis analyse(Blocks blocks, Base base, int threshold, int cutH) {
        Work work = new Work(blocks);
        int m = work.fill(blocks, base, threshold, cutH);
        return new Analysis(Arrays.copyOf(work.candidates, m), Arrays.copyOf(work.distances, m));
    }

    /** Tampons d'une analyse, réutilisables d'une coupe à l'autre. */
    private static final class Work {
        final int[] candidates;
        final long[] distances;
        private final boolean[] foreground;

        Work(Blocks blocks) {
            candidates = new int[blocks.count()];
            distances = new long[blocks.count()];
            foreground = new boolean[blocks.extRows() * blocks.extCols()];
        }

        /** Remplit les tampons ; nombre de candidats, en ordre raster. */
        int fill(Blocks blocks, Base base, int threshold, int cutH) {
            foregroundExt(foreground, blocks, base.polarity, threshold, cutH);
            int[] cand = candidates;
            long[] dist = distances;
            int n = blocks.count();
            int m = 0;
            for (int k = 0; k < n; k++) {
                if (Bits.get(base.eroded, k) && !blocks.isPadding(k) && !foregroundNear(blocks, foreground, k)) {
                    cand[m] = k;
                    dist[m] = distance(blocks.sums[k], threshold, base.polarity);
                    m++;
                }
            }
            return m;
        }

        /** Candidats de distance {@code d ≥ cut} parmi les {@code found} premiers : indices et masque ; leur nombre. */
        int roni(int found, long cut, int[] out, long[] bits) {
            int[] cand = candidates;
            long[] dist = distances;
            Arrays.fill(bits, 0);
            int n = 0;
            for (int i = 0; i < found; i++) {
                if (dist[i] >= cut) {
                    out[n++] = cand[i];
                    Bits.set(bits, cand[i]);
                }
            }
            return n;
        }
    }

    /**
     * Blocs de la grille étendue qui contiennent un pixel de premier plan : hors remplissage, du côté du corps à plus
     * de {@code cutH} niveaux de {@code q} ({@code q > T + cutH} en fond sombre, {@code q < T − cutH} en fond clair).
     */
    private static void foregroundExt(boolean[] fg, Blocks blocks, BackgroundPolarity polarity, int threshold, int cutH) {
        for (int e = 0; e < fg.length; e++) {
            fg[e] = polarity == BackgroundPolarity.DARK
                    ? blocks.maxQ[e] != Integer.MIN_VALUE && blocks.maxQ[e] > (long) threshold + cutH
                    : blocks.minQ[e] != Integer.MAX_VALUE && blocks.minQ[e] < (long) threshold - cutH;
        }
    }

    /** Un pixel de premier plan dans le voisinage de 3 × 3 blocs (grille étendue) du bloc complet {@code block} ? */
    private static boolean foregroundNear(Blocks blocks, boolean[] fg, int block) {
        int br = block / blocks.blockCols();
        int bc = block % blocks.blockCols();
        for (int dr = -1; dr <= 1; dr++) {
            int r = br + dr;
            if (r < 0 || r >= blocks.extRows()) continue;
            for (int dc = -1; dc <= 1; dc++) {
                int c = bc + dc;
                if (c >= 0 && c < blocks.extCols() && fg[r * blocks.extCols() + c]) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * La polarité ne peut pas basculer sur la copie : seuls les pixels du bord situés dans un bloc de la RONI bougent,
     * d'au plus {@code dq} niveaux, et seuls ceux à moins de {@code dq} niveaux du seuil ({@code q} dans
     * {@code [T − dq + 1, T + dq]}) peuvent changer de côté ; il faut {@code |sombres − clairs| > 2 F}, F leur nombre.
     */
    private static boolean polarityStable(Blocks blocks, Base base, int[] roni, int threshold, int dq) {
        long[] inRoni = Bits.alloc(blocks.count());
        for (int k : roni) Bits.set(inRoni, k);
        long flippable = 0;
        for (int i = 0; i < blocks.borderQ().length; i++) {
            int k = blocks.borderBlock()[i];
            int q = blocks.borderQ()[i];
            if (k >= 0 && Bits.get(inRoni, k) && q > (long) threshold - dq && q <= (long) threshold + dq) {
                flippable++;
            }
        }
        return Math.abs(base.dark - base.light) > 2 * flippable;
    }

    /**
     * Moitié de l'écart, en niveaux de {@code q}, entre le seuil et la moyenne des blocs du côté du corps (hors
     * remplissage) : borne de la coupe de premier plan que l'émetteur s'autorise. 0 sans bloc du côté du corps.
     */
    private static long halfContrast(Blocks blocks, Base base, int threshold) {
        long sum = 0;
        long count = 0;
        for (int k = 0; k < blocks.count(); k++) {
            if (!blocks.isPadding(k) && distance(blocks.sums[k], threshold, base.polarity) < 1) {
                sum += blocks.sums[k];
                count++;
            }
        }
        if (count == 0) {
            return 0;
        }
        double meanQ = (double) sum / (count * Q_SUM);
        double gap = base.polarity == BackgroundPolarity.DARK ? meanQ - threshold : threshold - meanQ;
        return Math.max(0, (long) Math.floor(gap / 2));
    }

    /** Aucune distance de candidat dans la bande {@code [C_j − ε, C_j + ε)} ? */
    static boolean blockBandEmpty(long[] distances, int j) {
        long eps = EmbeddingProfile.BLOCK_SUM_DRIFT;
        long cut = EmbeddingProfile.blockCut(j);
        for (long d : distances) {
            if (d >= cut - eps && d < cut + eps) {
                return false;
            }
        }
        return true;
    }

    /**
     * Aucun pixel des blocs de la RONI à moins de {@code dq} niveaux de la coupe de premier plan : en fond sombre,
     * {@code q ≤ T + cutH − dq} ; en fond clair, {@code q ≥ T − cutH + dq}.
     */
    private static boolean pixelBandEmpty(Blocks blocks, int[] roni, BackgroundPolarity polarity, int threshold,
                                          int cutH, int dq) {
        for (int b : roni) {
            int e = blocks.ext(b);
            if (polarity == BackgroundPolarity.DARK
                    ? blocks.maxQ[e] != Integer.MIN_VALUE && blocks.maxQ[e] > (long) threshold + cutH - dq
                    : blocks.minQ[e] != Integer.MAX_VALUE && blocks.minQ[e] < (long) threshold - cutH + dq) {
                return false;
            }
        }
        return true;
    }

    /**
     * Profil pour un seuil donné, sans aucun refus : première coupe {@code (h, j)} à bandes vides, sinon la coupe
     * {@code (0, 0)}.
     */
    static RoniProfile compute(PixelImage image, int threshold) {
        Blocks blocks = Blocks.of(image);
        Base base = base(blocks, threshold);
        int dq = EmbeddingProfile.pixelQDrift(image.effectiveBits());
        for (int h = 0; h < EmbeddingProfile.FOREGROUND_CUT_COUNT; h++) {
            int cutH = EmbeddingProfile.foregroundCut(h, image.effectiveBits());
            Analysis a = analyse(blocks, base, threshold, cutH);
            for (int j = 0; j < EmbeddingProfile.BLOCK_CUT_COUNT; j++) {
                int[] roni = a.roni(EmbeddingProfile.blockCut(j));
                if (blockBandEmpty(a.distances, j) && pixelBandEmpty(blocks, roni, base.polarity, threshold, cutH, dq)
                        && polarityStable(blocks, base, roni, threshold, dq)) {
                    return new RoniProfile(image.rows(), image.cols(), threshold, base.polarity,
                            h * EmbeddingProfile.BLOCK_CUT_COUNT + j, roni);
                }
            }
        }
        Analysis a = analyse(blocks, base, threshold, 0);
        return new RoniProfile(image.rows(), image.cols(), threshold, base.polarity, 0,
                a.roni(EmbeddingProfile.blockCut(0)));
    }

    /**
     * Masque pour un seuil et une coupe {@code h × BLOCK_CUT_COUNT + j} donnés, sans aucun refus ni contrôle de bande :
     * recalcul exact sur une copie avec les paramètres de l'original (tests de stabilité).
     */
    static RoniProfile profileAt(PixelImage image, int threshold, int cutIndex, int effectiveBits) {
        int h = cutIndex / EmbeddingProfile.BLOCK_CUT_COUNT;
        int j = cutIndex % EmbeddingProfile.BLOCK_CUT_COUNT;
        Blocks blocks = Blocks.of(image);
        Base base = base(blocks, threshold);
        Analysis a = analyse(blocks, base, threshold, EmbeddingProfile.foregroundCut(h, effectiveBits));
        return new RoniProfile(image.rows(), image.cols(), threshold, base.polarity, cutIndex,
                a.roni(EmbeddingProfile.blockCut(j)));
    }

    /** Ligne de diagnostic d'une coupe {@code (h, j)} (outil de mesure, sans effet sur la détection). */
    record CutDiagnostic(int h, int cutH, int candidates, int j, int roni, boolean blockBandEmpty,
                         boolean pixelBandEmpty, boolean polarityStable) {}

    /** Diagnostic : seuil, polarité, demi-contraste et coupes examinées, sans aucun refus. */
    record Diagnostic(int threshold, BackgroundPolarity polarity, long dark, long light, long halfContrast, int dq,
                      List<CutDiagnostic> cuts) {}

    static Diagnostic diagnose(PixelImage image) {
        Blocks blocks = Blocks.of(image);
        int threshold = otsuThreshold(image, blocks);
        Base base = base(blocks, threshold);
        int dq = EmbeddingProfile.pixelQDrift(image.effectiveBits());
        List<CutDiagnostic> cuts = new ArrayList<>();
        for (int h = 0; h < EmbeddingProfile.FOREGROUND_CUT_COUNT; h++) {
            int cutH = EmbeddingProfile.foregroundCut(h, image.effectiveBits());
            Analysis a = analyse(blocks, base, threshold, cutH);
            for (int j = 0; j < EmbeddingProfile.BLOCK_CUT_COUNT; j++) {
                int[] roni = a.roni(EmbeddingProfile.blockCut(j));
                cuts.add(new CutDiagnostic(h, cutH, a.candidates.length, j, roni.length, blockBandEmpty(a.distances, j),
                        pixelBandEmpty(blocks, roni, base.polarity, threshold, cutH, dq),
                        polarityStable(blocks, base, roni, threshold, dq)));
            }
        }
        return new Diagnostic(threshold, base.polarity, base.dark, base.light, halfContrast(blocks, base, threshold), dq,
                List.copyOf(cuts));
    }

    // ---------------------------------------------------------------------------------------------- utilitaires

    /**
     * Majorité des pixels du bord (image non signée), pour un masque de fond par pixel (utilitaire du parcours, hors
     * de la détection du profil 4) ; voir {@link #polarity(char[], boolean, int, int, int)}.
     */
    static BackgroundPolarity polarity(char[] px, int rows, int cols, int threshold) {
        return polarity(px, false, rows, cols, threshold);
    }

    /** Majorité des pixels du bord (chaque pixel compté une fois) ; égalité : fond sombre. */
    static BackgroundPolarity polarity(char[] px, boolean signed, int rows, int cols, int threshold) {
        long dark = 0;
        long light = 0;
        for (int i : borderIndices(rows, cols)) {
            if (qOf(PixelImage.decode(px[i], signed)) <= threshold) {
                dark++;
            } else {
                light++;
            }
        }
        return dark >= light ? BackgroundPolarity.DARK : BackgroundPolarity.LIGHT;
    }

    /** Indices des pixels du bord, chacun une fois (2 × (rows + cols) au plus). */
    private static int[] borderIndices(int rows, int cols) {
        int count = (rows == 1 || cols == 1) ? rows * cols : 2 * cols + 2 * (rows - 2);
        int[] out = new int[count];
        int k = 0;
        if (rows == 1 || cols == 1) {
            for (int i = 0; i < rows * cols; i++) {
                out[k++] = i;
            }
            return out;
        }
        for (int c = 0; c < cols; c++) {
            out[k++] = c;
            out[k++] = (rows - 1) * cols + c;
        }
        for (int r = 1; r < rows - 1; r++) {
            out[k++] = r * cols;
            out[k++] = r * cols + cols - 1;
        }
        return out;
    }

    /**
     * Fond connexe au bord (4-connexité), parcours itératif (aucune récursion), résultat en masque compacté.
     *
     * <p>La file est un anneau d'entiers de taille fixe ({@link #QUEUE_CAPACITY}) : ni {@code ArrayDeque<Integer>}
     * ni tableau de taille {@code rows × cols}. Si la frontière dépasse la file (images pathologiques), les pixels
     * en trop sont notés dans un masque « en attente » d'un bit par pixel, relu quand la file se vide. Le résultat
     * (l'ensemble connexe) ne dépend pas de l'ordre de visite.</p>
     */
    static long[] borderConnectedBackground(char[] px, int rows, int cols, int threshold,
                                            BackgroundPolarity polarity) {
        return borderConnectedBackground(px, false, rows, cols, threshold, polarity, QUEUE_CAPACITY);
    }

    /** Variante à capacité de file choisie (tests du débordement), image non signée. */
    static long[] borderConnectedBackground(char[] px, int rows, int cols, int threshold,
                                            BackgroundPolarity polarity, int queueCapacity) {
        return borderConnectedBackground(px, false, rows, cols, threshold, polarity, queueCapacity);
    }

    /** Fond connexe au bord, représentation {@code signed} et capacité de file choisies. */
    static long[] borderConnectedBackground(char[] px, boolean signed, int rows, int cols, int threshold,
                                            BackgroundPolarity polarity, int queueCapacity) {
        Flood flood = new Flood(px, signed, rows, cols, threshold, polarity,
                Math.max(1, Math.min(queueCapacity, rows * cols)));
        for (int i : borderIndices(rows, cols)) {
            flood.offer(i);
        }
        flood.run();
        return flood.seen;
    }

    /** Remplissage par diffusion, file bornée, débordement dans un masque compacté. */
    private static final class Flood {
        private final char[] px;
        private final boolean signed;
        private final int rows;
        private final int cols;
        private final int threshold;
        private final BackgroundPolarity polarity;
        final long[] seen;
        private final int[] ring;
        private int head;
        private int size;
        private long[] pending;
        private long pendingCount;

        Flood(char[] px, boolean signed, int rows, int cols, int threshold, BackgroundPolarity polarity,
              int capacity) {
            this.px = px;
            this.signed = signed;
            this.rows = rows;
            this.cols = cols;
            this.threshold = threshold;
            this.polarity = polarity;
            this.seen = Bits.alloc(rows * cols);
            this.ring = new int[capacity];
        }

        void offer(int j) {
            if (!Bits.get(seen, j) && polarity.isBackground(qOf(PixelImage.decode(px[j], signed)), threshold)) {
                Bits.set(seen, j);
                push(j);
            }
        }

        private void push(int j) {
            if (size < ring.length) {
                enqueue(j);
            } else {
                if (pending == null) {
                    pending = Bits.alloc(rows * cols);
                }
                Bits.set(pending, j);
                pendingCount++;
            }
        }

        private void enqueue(int j) {
            int slot = head + size;
            ring[slot >= ring.length ? slot - ring.length : slot] = j;
            size++;
        }

        void run() {
            while (true) {
                while (size > 0) {
                    int i = ring[head];
                    head = head + 1 == ring.length ? 0 : head + 1;
                    size--;
                    int r = i / cols;
                    int c = i - r * cols;
                    if (r > 0) offer(i - cols);
                    if (r < rows - 1) offer(i + cols);
                    if (c > 0) offer(i - 1);
                    if (c < cols - 1) offer(i + 1);
                }
                if (pendingCount == 0) {
                    pending = null;
                    return;
                }
                refill();
            }
        }

        /** Recharge la file depuis le masque « en attente », jusqu'à la remplir. */
        private void refill() {
            for (int w = 0; w < pending.length && size < ring.length; w++) {
                long word = pending[w];
                while (word != 0 && size < ring.length) {
                    int b = Long.numberOfTrailingZeros(word);
                    word &= word - 1;
                    pending[w] &= ~(1L << b);
                    pendingCount--;
                    enqueue((w << 6) + b);
                }
            }
        }
    }

    /**
     * Érosion binaire par un carré de côté {@code 2 × radius + 1} ; l'extérieur de l'image compte comme du fond
     * (bit à 1). Séparable : minimum glissant en ligne puis en colonne, O(n) quel que soit le rayon. Mémoire : un
     * masque compacté temporaire et un compteur par colonne.
     */
    static void erodeInPlace(long[] mask, int rows, int cols, int radius) {
        long[] tmp = Bits.alloc(rows * cols);
        // Passe en ligne : tmp[r][c] = aucun « non-fond » dans [c - radius, c + radius].
        for (int r = 0; r < rows; r++) {
            int base = r * cols;
            int zeros = 0;
            for (int c = 0; c <= Math.min(radius, cols - 1); c++) {
                if (!Bits.get(mask, base + c)) zeros++;
            }
            for (int c = 0; c < cols; c++) {
                if (zeros == 0) Bits.set(tmp, base + c);
                int out = c - radius;
                if (out >= 0 && !Bits.get(mask, base + out)) zeros--;
                int in = c + radius + 1;
                if (in < cols && !Bits.get(mask, base + in)) zeros++;
            }
        }
        // Passe en colonne, ligne par ligne (accès mémoire séquentiels) : un compteur par colonne.
        int[] zeros = new int[cols];
        for (int r = 0; r <= Math.min(radius, rows - 1); r++) {
            int base = r * cols;
            for (int c = 0; c < cols; c++) {
                if (!Bits.get(tmp, base + c)) zeros[c]++;
            }
        }
        for (int r = 0; r < rows; r++) {
            int base = r * cols;
            for (int c = 0; c < cols; c++) {
                Bits.put(mask, base + c, zeros[c] == 0);
            }
            int out = r - radius;
            if (out >= 0) {
                int ob = out * cols;
                for (int c = 0; c < cols; c++) {
                    if (!Bits.get(tmp, ob + c)) zeros[c]--;
                }
            }
            int in = r + radius + 1;
            if (in < rows) {
                int ib = in * cols;
                for (int c = 0; c < cols; c++) {
                    if (!Bits.get(tmp, ib + c)) zeros[c]++;
                }
            }
        }
    }

    /** Adaptateur de test : même érosion sur un {@code boolean[]} (compacté, érodé, puis décompacté). */
    static void erodeInPlace(boolean[] mask, int rows, int cols, int radius) {
        long[] bits = Bits.alloc(mask.length);
        for (int i = 0; i < mask.length; i++) {
            if (mask[i]) Bits.set(bits, i);
        }
        erodeInPlace(bits, rows, cols, radius);
        for (int i = 0; i < mask.length; i++) {
            mask[i] = Bits.get(bits, i);
        }
    }
}
