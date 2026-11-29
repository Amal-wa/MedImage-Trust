package tn.medimagetrust.bench;

import java.awt.geom.AffineTransform;
import java.awt.image.AffineTransformOp;
import java.awt.image.BufferedImage;
import java.awt.image.WritableRaster;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.function.IntUnaryOperator;
import java.util.function.LongFunction;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.ImageOutputStream;
import tn.medimagetrust.embedding.EmbeddingException;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.FBlockReader;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.AttributionReport;
import tn.medimagetrust.fingerprint.ExtractedWord;
import tn.medimagetrust.fingerprint.FingerprintEmbedder;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.fingerprint.HmacSha256Prf;
import tn.medimagetrust.fingerprint.Prf;
import tn.medimagetrust.fingerprint.TardosCodeGenerator;

/**
 * Banc de robustesse (SEC-D04) sur la vraie chaîne : {@code EmbeddingSession} (RONI, F par QIM, S, W, contrôle
 * final) et {@code FingerprintService} (code de Tardos, analyse). Les fantômes viennent de
 * {@link Phantoms} (tests d'embedding), réutilisés sans copie.
 *
 * <p>Pour chaque fantôme (8 bits et 12 bits), N copies sont marquées (N = 20 par défaut, propriété
 * {@code -Dbench.copies=N}), chacune pour un destinataire parmi 64. Scénarios : sans attaque ; JPEG qualité 0,75
 * (passage en 8 bits dans la fenêtre de la dynamique réelle de l'original, {@code [vmin, vmin + 2^B_eff − 1]},
 * compression, décompression, retour à l'échelle d'origine ; prompt 12, voir {@link #jpeg(PixelImage, int, int)}) ;
 * le même JPEG dans l'ancienne fenêtre fixe {@code [0, 2^BitsStored − 1]}, rapporté sans bloquer ({@link #JPEG_FIXED}) ; redimensionnement à 75 % puis retour à la taille d'origine, en bilinéaire (l'analyste connaît
 * les dimensions de l'émission). Tout passe par ImageIO et Java 2D, sans dépendance externe.</p>
 *
 * <p>L'extraction reçoit la profondeur effective B_eff enregistrée à l'émission ({@code EmbeddingResult.effectiveBits()}),
 * comme le fera le registre : {@code FBlockReader.of(copie, partitions, B_eff)}. Δ n'est jamais lu dans la copie attaquée.
 * Une copie produite en mode signé est attaquée dans son domaine signé (décalage qui garde toutes les valeurs du même
 * côté de 32 768 pour le redimensionnement, voir {@link #resizeOffset} ; fenêtre de la dynamique réelle pour le
 * JPEG, comme un visualiseur).</p>
 *
 * <p>Critères d'acceptation bloquants : vrai destinataire accusé dans toutes les copies de chaque scénario (sans
 * attaque, JPEG Q75, redimensionnement à 75 %, en 8 et en 12 bits), faux positifs ≤ 1 %, PSNR ≥ 40 dB. Le programme
 * sort avec le code 1 si l'un d'eux n'est pas tenu. Une récupération des bits F sous 95 % produit un avertissement
 * GitHub ({@code ::warning::}) sans échec.</p>
 *
 * <p>Section « Corpus réel » ({@link CorpusBench}) : exécutée si {@code MEDIMAGE_CORPUS_DIR} est défini, N copies
 * par fichier marquable ({@code -Dbench.corpus.copies=N}, 5 par défaut). Ses critères 1 à 5 sont bloquants (code de
 * sortie 1, ligne {@code ::error::} qui nomme le critère) ; le critère 6 est rapporté par un {@code ::warning::}.</p>
 *
 * <p>Lancement : {@code mvn -B -f middleware/pom.xml -pl api -am test-compile exec:java@attack-bench}
 * (dans le réacteur, sans installation) ; rapport dans {@code middleware/api/target/bench/report.md} et
 * {@code report.json}. Clé K_F de test fixe, jamais utilisée en production.</p>
 */
public final class AttackBench {

    static final long TEST_SEED_BENCH = 0x42454E43L;
    static final int RECIPIENTS = 64;
    static final double MIN_PSNR_DB = 40.0;
    static final double MAX_FALSE_POSITIVE_RATE = 0.01;
    static final double MIN_RECOVERY = 0.95;
    /** Part des copies dont le vrai destinataire doit être accusé, dans chaque scénario (critère bloquant). */
    static final double MIN_ATTRIBUTION = 1.0;
    static final float JPEG_QUALITY = 0.75f;
    static final double RESIZE_FACTOR = 0.75;

    /** Scénario JPEG bloquant : fenêtre de la dynamique réelle, {@code [vmin, vmin + 2^B_eff − 1]}. */
    static final String JPEG = "JPEG Q75";
    /**
     * Scénario JPEG informatif, non bloquant : ancienne fenêtre fixe sur toute la plage stockée,
     * {@code [0, 2^BitsStored − 1]} (prompts 08 à 11). Rapporté avec les mêmes colonnes, hors code de sortie.
     */
    static final String JPEG_FIXED = "JPEG Q75, fenêtre fixe (informatif)";

    /** Un scénario entre-t-il dans les critères bloquants ? Seul le JPEG à fenêtre fixe est informatif. */
    static boolean blocking(String scenario) {
        return !JPEG_FIXED.equals(scenario);
    }

    private AttackBench() {}

    /** Résultats d'un scénario (sans attaque, JPEG, redimensionnement) sur un fantôme. */
    static final class Scenario {
        final String name;
        long bitsOk;
        long bitsTotal;
        int analyses;
        int trueAccused;
        int innocentAccusedCopies;

        Scenario(String name) {
            this.name = name;
        }

        double recovery() { return bitsTotal == 0 ? 0 : (double) bitsOk / bitsTotal; }
        double attribution() { return analyses == 0 ? 0 : (double) trueAccused / analyses; }
        double falsePositiveRate() { return analyses == 0 ? 0 : (double) innocentAccusedCopies / analyses; }
    }

    /** Résultats d'un fantôme. */
    static final class PhantomResult {
        final String name;
        int marked;
        int refused;
        final List<String> refusals = new ArrayList<>();
        double psnrSum;
        double psnrMin = Double.POSITIVE_INFINITY;
        int signedCopies;
        int qimDelta;
        int unmarkedAnalyses;
        int unmarkedAccusations;
        /** Profondeur effective B_eff de l'émission (registre), 0 si aucune copie marquée. */
        int effectiveBits;
        final Map<String, Scenario> scenarios = new LinkedHashMap<>();

        PhantomResult(String name) {
            this.name = name;
            for (String s : List.of("sans attaque", JPEG, "redimensionnement 75 %", JPEG_FIXED)) {
                scenarios.put(s, new Scenario(s));
            }
        }

        double psnrMean() { return marked == 0 ? 0 : psnrSum / marked; }
        double unmarkedFalsePositiveRate() {
            return unmarkedAnalyses == 0 ? 0 : (double) unmarkedAccusations / unmarkedAnalyses;
        }
    }

    public static void main(String[] args) throws IOException {
        Path out = Path.of(args.length > 0 ? args[0] : "target/bench");
        int copies = Integer.getInteger("bench.copies", 20);
        if (copies < 1) throw new IllegalArgumentException("bench.copies doit être >= 1");

        byte[] key = new byte[32];
        new Random(TEST_SEED_BENCH).nextBytes(key); // clé K_F de test, déterministe
        Prf prf = new HmacSha256Prf(key);
        FingerprintService service = new FingerprintService(prf);
        FingerprintEmbedder embedder = new FingerprintEmbedder(prf);
        TardosCodeGenerator generator = new TardosCodeGenerator(prf);
        List<String> recipients = new ArrayList<>();
        for (int i = 0; i < RECIPIENTS; i++) recipients.add("recipient-" + i);

        List<PhantomResult> results = new ArrayList<>();
        results.add(run("12 bits (512 × 512)", Phantoms.normalSpec(), copies, service, embedder, generator, recipients));
        results.add(run("8 bits (512 × 512)",
                new Phantoms.Spec(512, 512, 8, Photometric.MONOCHROME2, 30, 3, 153, 12, 256, 256, 150, 190),
                copies, service, embedder, generator, recipients));

        // Corpus réel (si MEDIMAGE_CORPUS_DIR est défini) : critères 1 à 5 bloquants, critère 6 rapporté.
        int corpusCopies = Integer.getInteger("bench.corpus.copies", 5);
        if (corpusCopies < 1) throw new IllegalArgumentException("bench.corpus.copies doit être >= 1");
        Path manifest = Path.of(args.length > 1 ? args[1] : "../../docs/CORPUS.md");
        Optional<CorpusBench.Section> corpus = CorpusBench.run(manifest, corpusCopies, service, embedder, generator,
                recipients);

        Files.createDirectories(out);
        String md = markdown(results, copies) + CorpusBench.markdown(corpus);
        Files.writeString(out.resolve("report.md"), md, StandardCharsets.UTF_8);
        Files.writeString(out.resolve("report.json"), json(results, copies), StandardCharsets.UTF_8);
        System.out.println(md);

        int code = exitCode(results, System.out);
        if (corpus.isPresent()) {
            code |= CorpusBench.exitCode(corpus.get(), System.out);
        }
        System.out.println("Rapport : " + out.resolve("report.md").toAbsolutePath());
        if (code != 0) System.exit(code);
    }

    /**
     * Applique les critères d'acceptation aux résultats : écrit sur {@code log} une ligne {@code ::error::} par
     * critère bloquant non tenu et une ligne {@code ::warning::} par récupération des bits F sous 95 %, puis renvoie
     * le code de sortie du banc (1 si un critère bloquant n'est pas tenu, 0 sinon).
     */
    static int exitCode(List<PhantomResult> results, PrintStream log) {
        boolean failed = false;
        for (PhantomResult r : results) {
            if (r.marked == 0) {
                log.println("::error::" + r.name + " : aucune copie marquée");
                failed = true;
                continue;
            }
            if (r.psnrMin < MIN_PSNR_DB) {
                log.printf(Locale.ROOT, "::error::%s : PSNR minimal %.2f dB < 40 dB%n", r.name, r.psnrMin);
                failed = true;
            }
            if (r.unmarkedFalsePositiveRate() > MAX_FALSE_POSITIVE_RATE) {
                log.printf(Locale.ROOT, "::error::%s : faux positifs sur images non marquées %.2f %% > 1 %%%n",
                        r.name, 100 * r.unmarkedFalsePositiveRate());
                failed = true;
            }
            for (Scenario s : r.scenarios.values()) {
                if (!blocking(s.name)) {
                    continue; // JPEG à fenêtre fixe : rapporté, jamais dans le code de sortie ni en avertissement
                }
                if (s.falsePositiveRate() > MAX_FALSE_POSITIVE_RATE) {
                    log.printf(Locale.ROOT, "::error::%s, %s : faux positifs %.2f %% > 1 %%%n",
                            r.name, s.name, 100 * s.falsePositiveRate());
                    failed = true;
                }
                if (s.attribution() < MIN_ATTRIBUTION) {
                    log.printf(Locale.ROOT, "::error::%s, %s : vrai destinataire accusé dans %d copies sur %d%n",
                            r.name, s.name, s.trueAccused, s.analyses);
                    failed = true;
                }
                if (s.recovery() < MIN_RECOVERY) {
                    log.printf(Locale.ROOT,
                            "::warning::%s, %s : récupération des bits F %.2f %% < 95 %% (critère non bloquant, voir « Critère de mesure »)%n",
                            r.name, s.name, 100 * s.recovery());
                }
            }
        }
        return failed ? 1 : 0;
    }

    static PhantomResult run(String name, Phantoms.Spec spec, int copies, FingerprintService service,
                             FingerprintEmbedder embedder, TardosCodeGenerator generator, List<String> recipients) {
        return run(name, spec, copies, service, embedder, generator, recipients, IntUnaryOperator.identity());
    }

    /**
     * Comme {@link #run(String, Phantoms.Spec, int, FingerprintService, FingerprintEmbedder, TardosCodeGenerator,
     * List)}, avec la profondeur passée à l'extraction donnée par {@code extractionBits} à partir de celle du registre
     * (identité dans le banc ; un test du banc s'en sert pour simuler un mauvais Δ et vérifier que l'échec est signalé).
     */
    static PhantomResult run(String name, Phantoms.Spec spec, int copies, FingerprintService service,
                             FingerprintEmbedder embedder, TardosCodeGenerator generator, List<String> recipients,
                             IntUnaryOperator extractionBits) {
        return runImages(name, spec.bitsStored(), TEST_SEED_BENCH, seed -> Phantoms.build(spec, seed).image(), copies,
                service, embedder, generator, recipients, extractionBits);
    }

    /**
     * Boucle du banc sur des originaux donnés : {@code originalFor} reçoit la graine de la copie (fantôme construit
     * avec cette graine ; image du corpus réel, identique pour toutes les copies). La graine de la copie {@code i} est
     * {@code seedBase + 1000 i + B}.
     */
    static PhantomResult runImages(String name, int bitsStored, long seedBase, LongFunction<PixelImage> originalFor,
                                   int copies, FingerprintService service, FingerprintEmbedder embedder,
                                   TardosCodeGenerator generator, List<String> recipients,
                                   IntUnaryOperator extractionBits) {
        PhantomResult result = new PhantomResult(name);
        result.qimDelta = EmbeddingProfile.qimDelta(bitsStored);
        for (int i = 0; i < copies; i++) {
            long seed = seedBase + 1000L * i + bitsStored;
            Random rnd = new Random(seed);
            PixelImage original = originalFor.apply(seed);
            byte[] imageId = id(seed);
            byte[] emissionId = id(seed ^ 0x5A5A5A5AL);
            String recipient = recipients.get(i % recipients.size());

            EmbeddingSession session;
            EmbeddingResult emission;
            try {
                session = EmbeddingSession.open(original);
                service.embed(session.fChannel(), session.maskDigest(),
                        service.prepare(imageId, emissionId, recipient));
                byte[] s = new byte[64];
                byte[] w = new byte[208];
                rnd.nextBytes(s);
                rnd.nextBytes(w);
                session.writeS(s);
                session.writeW(w);
                emission = session.finish();
            } catch (EmbeddingException e) {
                result.refused++;
                result.refusals.add(e.auditCode());
                continue;
            }
            result.marked++;
            PixelImage marked = emission.image();
            if (emission.signedOutput()) result.signedCopies++;
            // Profondeur effective enregistrée dans le registre d'émission : c'est elle qui fixe Δ à l'analyse.
            result.qimDelta = emission.qimDelta();
            result.effectiveBits = emission.effectiveBits();
            int registryBits = extractionBits.applyAsInt(emission.effectiveBits());
            double psnr = psnr(original, marked, original.maxValue());
            result.psnrSum += psnr;
            result.psnrMin = Math.min(result.psnrMin, psnr);

            Partitions partitions = session.partitions();
            byte[] maskDigest = session.maskDigest();
            byte[] expected = generator.symbols(imageId, recipient);

            Map<String, PixelImage> attacked = new LinkedHashMap<>();
            attacked.put("sans attaque", marked);
            attacked.put(JPEG, image(marked, jpeg(marked, lowestValue(original), emission.effectiveBits())));
            attacked.put("redimensionnement 75 %", image(marked, resize(marked)));
            attacked.put(JPEG_FIXED, image(marked, jpeg(marked)));
            for (Map.Entry<String, PixelImage> e : attacked.entrySet()) {
                Scenario sc = result.scenarios.get(e.getKey());
                FBlockReader reader = FBlockReader.of(e.getValue(), partitions, registryBits);
                ExtractedWord word = embedder.extract(reader, maskDigest);
                byte[] got = word.symbols();
                for (int j = 0; j < expected.length; j++) {
                    if (got[j] == expected[j]) sc.bitsOk++;
                }
                sc.bitsTotal += expected.length;
                AttributionReport report = service.analyze(imageId, reader, maskDigest, recipients, Optional.empty());
                sc.analyses++;
                boolean trueAccused = false;
                boolean innocent = false;
                for (AttributionReport.Accusation a : report.accused()) {
                    if (a.recipientId().equals(recipient)) trueAccused = true; else innocent = true;
                }
                if (trueAccused) sc.trueAccused++;
                if (innocent) sc.innocentAccusedCopies++;
            }

            // Copie d'innocents : l'image non marquée n'a été remise à personne ; toute accusation est un faux positif.
            AttributionReport clean = service.analyze(imageId, FBlockReader.of(original, partitions, registryBits),
                    maskDigest, recipients, Optional.empty());
            result.unmarkedAnalyses++;
            if (!clean.accused().isEmpty()) result.unmarkedAccusations++;
        }
        return result;
    }

    // --- Attaques ------------------------------------------------------------------------------------------------

    /**
     * JPEG qualité 0,75 : fenêtre fixe {@code [0, maxValue]} → 8 bits (une valeur hors fenêtre d'une copie signée est
     * rendue au bord de la fenêtre, comme dans un visualiseur), compression, décompression, retour à l'échelle.
     */
    static int[] jpeg(PixelImage img) {
        return jpeg(img, 0, img.bitsStored());
    }

    /**
     * JPEG qualité 0,75 dans la fenêtre {@code [lo, lo + 2^bits − 1]} (prompt 12 : dynamique réelle de l'original,
     * {@code lo} = plus petite valeur hors remplissage, {@code bits} = B_eff du registre, comme le fenêtrage par défaut
     * d'un visualiseur) : passage en 8 bits, compression, décompression, retour à l'échelle. Une valeur hors de la
     * fenêtre est rendue au bord. Avec {@code lo = 0} et {@code bits = BitsStored}, c'est la fenêtre fixe du prompt 08.
     */
    static int[] jpeg(PixelImage img, int lo, int bits) {
        int rows = img.rows();
        int cols = img.cols();
        int max = (1 << bits) - 1;
        BufferedImage gray = new BufferedImage(cols, rows, BufferedImage.TYPE_BYTE_GRAY);
        WritableRaster raster = gray.getRaster();
        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < cols; c++) {
                int v = Math.max(0, Math.min(max, img.pixel(r * cols + c) - lo));
                raster.setSample(c, r, 0, (int) Math.round(v * 255.0 / max));
            }
        }
        try {
            ImageWriter writer = ImageIO.getImageWritersByFormatName("jpeg").next();
            ImageWriteParam param = writer.getDefaultWriteParam();
            param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            param.setCompressionQuality(JPEG_QUALITY);
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (ImageOutputStream ios = ImageIO.createImageOutputStream(bytes)) {
                writer.setOutput(ios);
                writer.write(null, new IIOImage(gray, null, null), param);
            } finally {
                writer.dispose();
            }
            BufferedImage back = ImageIO.read(new ByteArrayInputStream(bytes.toByteArray()));
            int[] out = new int[rows * cols];
            for (int r = 0; r < rows; r++) {
                for (int c = 0; c < cols; c++) {
                    int g = back.getRaster().getSample(c, r, 0);
                    out[r * cols + c] = lo + (int) Math.min(max, Math.round(g * (double) max / 255.0));
                }
            }
            return out;
        } catch (IOException e) {
            throw new IllegalStateException("JPEG indisponible", e);
        }
    }

    /**
     * Redimensionnement à 75 % puis retour à la taille d'origine, en bilinéaire, sur toute la profondeur. Une copie
     * signée est décalée de 32 768 pour tenir dans un raster non signé, puis ramenée.
     */
    static int[] resize(PixelImage img) {
        int rows = img.rows();
        int cols = img.cols();
        int offset = resizeOffset(img);
        BufferedImage src = new BufferedImage(cols, rows, BufferedImage.TYPE_USHORT_GRAY);
        WritableRaster sr = src.getRaster();
        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < cols; c++) sr.setSample(c, r, 0, img.pixel(r * cols + c) + offset);
        }
        int smallCols = (int) Math.round(cols * RESIZE_FACTOR);
        int smallRows = (int) Math.round(rows * RESIZE_FACTOR);
        WritableRaster small = sr.createCompatibleWritableRaster(smallCols, smallRows);
        new AffineTransformOp(AffineTransform.getScaleInstance((double) smallCols / cols, (double) smallRows / rows),
                AffineTransformOp.TYPE_BILINEAR).filter(sr, small);
        WritableRaster back = sr.createCompatibleWritableRaster(cols, rows);
        new AffineTransformOp(AffineTransform.getScaleInstance((double) cols / smallCols, (double) rows / smallRows),
                AffineTransformOp.TYPE_BILINEAR).filter(small, back);
        int max = img.signed() ? Short.MAX_VALUE : img.maxValue();
        int[] out = new int[rows * cols];
        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < cols; c++) out[r * cols + c] = Math.min(max, back.getSample(c, r, 0) - offset);
        }
        return out;
    }

    // --- Outils --------------------------------------------------------------------------------------------------

    /** Plus petite valeur hors remplissage de l'original (bas de la fenêtre JPEG). */
    static int lowestValue(PixelImage original) {
        boolean padded = original.pixelPaddingValue().isPresent();
        int min = Integer.MAX_VALUE;
        for (int i = 0; i < original.pixelCount(); i++) {
            int v = original.pixel(i);
            if (padded && isPadding(original, v)) continue;
            min = Math.min(min, v);
        }
        return min == Integer.MAX_VALUE ? 0 : min;
    }

    private static boolean isPadding(PixelImage img, int v) {
        int a = img.pixelPaddingValue().getAsInt();
        int b = img.pixelPaddingRangeLimit().orElse(a);
        return v >= Math.min(a, b) && v <= Math.max(a, b);
    }

    /**
     * Décalage appliqué avant le redimensionnement Java 2D ({@code TYPE_USHORT_GRAY}). L'interpolation bilinéaire de
     * Java 2D sur un raster 16 bits non signé est fausse quand des valeurs voisines passent de part et d'autre de
     * 32 768 (le bit de poids fort est traité comme un signe) : toutes les valeurs décalées doivent rester du même côté.
     * Image dans {@code [0, 32 767]} : décalage nul (comportement inchangé pour les fantômes 8 et 12 bits) ; sinon
     * (copie signée, ou valeurs au-delà de 32 767), la plus petite valeur est placée à 32 768.
     *
     * @throws IllegalStateException si la plage de l'image dépasse 32 767 niveaux (aucun décalage ne convient)
     */
    static int resizeOffset(PixelImage img) {
        int min = Integer.MAX_VALUE;
        int max = Integer.MIN_VALUE;
        for (int i = 0; i < img.pixelCount(); i++) {
            int v = img.pixel(i);
            min = Math.min(min, v);
            max = Math.max(max, v);
        }
        if (min >= 0 && max <= Short.MAX_VALUE) {
            return 0;
        }
        if (max - min > Short.MAX_VALUE) {
            throw new IllegalStateException("plage trop large pour le redimensionnement Java 2D");
        }
        return 32_768 - min;
    }

    /**
     * Copie attaquée de mêmes attributs que {@code like} : non signée si toutes les valeurs tiennent dans
     * {@code [0, maxValue]}, signée sinon (l'attaquant garde le domaine signé de la copie).
     */
    static PixelImage image(PixelImage like, int[] values) {
        int max = like.maxValue();
        boolean inRange = true;
        for (int v : values) {
            if (v < 0 || v > max) {
                inRange = false;
                break;
            }
        }
        if (inRange) {
            return PixelImage.fromInts(like.rows(), like.cols(), like.bitsStored(), like.photometric(), values,
                    like.burnedInAnnotation(), like.overlayPresent());
        }
        short[] sv = new short[values.length];
        for (int i = 0; i < sv.length; i++) sv[i] = (short) Math.max(Short.MIN_VALUE, Math.min(Short.MAX_VALUE, values[i]));
        return PixelImage.signedFromShorts(like.rows(), like.cols(), like.bitsStored(), like.photometric(), sv,
                like.burnedInAnnotation(), like.overlayPresent());
    }

    /** PSNR (dB) entre l'original et la copie, sur les valeurs décodées, avec {@code MAX = 2^B − 1} de l'original. */
    static double psnr(PixelImage a, PixelImage b, int max) {
        double sum = 0;
        int n = a.pixelCount();
        for (int i = 0; i < n; i++) {
            double d = a.pixel(i) - b.pixel(i);
            sum += d * d;
        }
        return sum == 0 ? Double.POSITIVE_INFINITY : 10 * Math.log10((double) max * max / (sum / n));
    }

    static byte[] id(long seed) {
        return ByteBuffer.allocate(16).putLong(seed).putLong(~seed).array();
    }

    // --- Rapports ------------------------------------------------------------------------------------------------

    static String pct(double v) {
        return String.format(Locale.ROOT, "%.2f %%", 100 * v);
    }

    static String markdown(List<PhantomResult> results, int copies) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Banc de robustesse (SEC-D04)\n\n");
        sb.append(String.format(Locale.ROOT, "Copies demandées par fantôme : %d ; destinataires candidats : %d ; "
                + "JPEG qualité %.2f ; redimensionnement %.0f %% puis retour, bilinéaire.%n%n",
                copies, RECIPIENTS, JPEG_QUALITY, RESIZE_FACTOR * 100));
        sb.append("Critères d'acceptation : vrai destinataire accusé dans toutes les copies de chaque scénario ")
                .append("(bloquant), faux positifs ≤ 1 % (bloquant), PSNR ≥ 40 dB (bloquant), récupération des bits F ")
                .append("≥ 95 % (avertissement).\n\n");
        sb.append("## Marquage\n\n| Fantôme | Δ(B) | Copies marquées | dont signées | Refusées | Motifs de refus | ")
                .append("PSNR moyen | PSNR minimal |\n|---|---|---|---|---|---|---|---|\n");
        for (PhantomResult r : results) {
            sb.append(String.format(Locale.ROOT, "| %s | %d | %d | %d | %d | %s | %.2f dB | %.2f dB |%n", r.name,
                    r.qimDelta, r.marked, r.signedCopies, r.refused,
                    r.refusals.isEmpty() ? "—" : String.join(", ", r.refusals), r.psnrMean(),
                    r.marked == 0 ? 0.0 : r.psnrMin));
        }
        sb.append("\n## Attaques\n\n| Fantôme | Scénario | Bits F relus | Vrai destinataire accusé | ")
                .append("Faux positifs (innocent accusé) | Statut |\n|---|---|---|---|---|---|\n");
        for (PhantomResult r : results) {
            for (Scenario s : r.scenarios.values()) {
                String status = !blocking(s.name) ? "informatif (non bloquant)"
                        : s.falsePositiveRate() > MAX_FALSE_POSITIVE_RATE ? "ÉCHEC (faux positifs)"
                        : s.attribution() < MIN_ATTRIBUTION ? "ÉCHEC (attribution)"
                        : s.recovery() < MIN_RECOVERY ? "avertissement (récupération < 95 %)" : "OK";
                sb.append(String.format(Locale.ROOT, "| %s | %s | %s | %d / %d (%s) | %s | %s |%n", r.name, s.name,
                        pct(s.recovery()), s.trueAccused, s.analyses, pct(s.attribution()),
                        pct(s.falsePositiveRate()), status));
            }
        }
        sb.append("\n## Copies d'innocents (images non marquées)\n\n| Fantôme | Analyses | Accusations | Taux |\n")
                .append("|---|---|---|---|\n");
        for (PhantomResult r : results) {
            sb.append(String.format(Locale.ROOT, "| %s | %d | %d | %s |%n", r.name, r.unmarkedAnalyses,
                    r.unmarkedAccusations, pct(r.unmarkedFalsePositiveRate())));
        }
        sb.append("\n## Critère de mesure\n\n")
                .append("La récupération est mesurée de deux façons (taux de bits F relus, attribution du vrai ")
                .append("destinataire) et sur deux profondeurs (8 et 12 bits). Critères bloquants : le vrai destinataire ")
                .append("est accusé dans toutes les copies de chaque scénario (sans attaque, JPEG Q75, redimensionnement ")
                .append("à 75 %), faux positifs ≤ 1 %, PSNR ≥ 40 dB. Une récupération des bits F sous 95 % produit un ")
                .append("avertissement, non bloquant : le code de Tardos tolère une part de bits erronés, et c'est ")
                .append("l'attribution qui décide.\n");
        sb.append(jpegWindows());
        sb.append(correctionApplied(results));
        return sb.toString();
    }

    /** Section « Fenêtres du JPEG » : scénario bloquant et scénario informatif. */
    static String jpegWindows() {
        return "\n## Fenêtres du JPEG\n\n"
                + "Deux scénarios JPEG Q75, mêmes copies, même lecture (B_eff du registre) ; seule la fenêtre de passage en "
                + "8 bits change.\n\n"
                + "| Scénario | Fenêtre | Statut |\n|---|---|---|\n"
                + "| « " + JPEG + " » | dynamique réelle de l'original, `[vmin, vmin + 2^B_eff − 1]` (`vmin` : plus petite "
                + "valeur hors remplissage), comme le fenêtrage par défaut d'un visualiseur et le pic du PSNR | bloquant |\n"
                + "| « " + JPEG_FIXED + " » | fixe sur toute la plage stockée, `[0, 2^BitsStored − 1]` (fenêtre des prompts "
                + "08 à 11) | informatif : ni code de sortie, ni avertissement |\n\n"
                + "Les deux fenêtres coïncident quand B_eff = BitsStored et `vmin` = 0. Quand la dynamique réelle n'occupe "
                + "qu'une partie du conteneur, la fenêtre fixe consacre moins de niveaux de gris à l'image : une marche de "
                + "8 bits vaut `2^BitsStored / 256` valeurs, à comparer à la marge de décision Δ(B_eff)/4 de la QIM. Le "
                + "scénario informatif mesure ce cas défavorable (export JPEG sans fenêtrage).\n";
    }

    /** Section « Correction appliquée » : Δ(B) et les chiffres 12 bits de ce passage. */
    static String correctionApplied(List<PhantomResult> results) {
        StringBuilder sb = new StringBuilder("\n## Correction appliquée\n\n");
        sb.append("**Pas QIM proportionnel à la profondeur : Δ(B) = 12 × 2^(B − 8)** (`EmbeddingProfile.qimDelta`), ")
                .append("soit Δ(8) = 12 et Δ(12) = 192. Avec le pas fixe Δ = 12, une image 12 bits perdait F sous ")
                .append("JPEG Q75 (le passage en 8 bits ramenait le pas à moins d'un niveau de gris) et sous le ")
                .append("redimensionnement à 75 % (écart d'interpolation bien supérieur à Δ/4) : environ 50 % des bits ")
                .append("relus, aucune attribution. Avec Δ(B), le pas relatif à la dynamique est le même qu'en 8 bits. ")
                .append("La profondeur B_eff est enregistrée à l'émission (`EmbeddingResult.effectiveBits()`) et redonnée à ")
                .append("l'extraction, comme le fera le registre : Δ n'est jamais lu dans la copie analysée.\n");
        for (PhantomResult r : results) {
            if (!r.name.startsWith("12 bits")) continue;
            Scenario jpeg = r.scenarios.get("JPEG Q75");
            Scenario resize = r.scenarios.get("redimensionnement 75 %");
            sb.append(String.format(Locale.ROOT, "%nMesures de ce passage, %s. ", r.name));
            sb.append(String.format(Locale.ROOT,
                    "JPEG Q75 : %s des bits F relus, vrai destinataire accusé %d / %d ; redimensionnement 75 %% : %s des "
                            + "bits, vrai destinataire accusé %d / %d ; faux positifs %s et %s ; copies en mode signé : "
                            + "%d / %d ; PSNR minimal %.2f dB.%n",
                    pct(jpeg.recovery()), jpeg.trueAccused, jpeg.analyses, pct(resize.recovery()), resize.trueAccused,
                    resize.analyses, pct(jpeg.falsePositiveRate()), pct(resize.falsePositiveRate()), r.signedCopies,
                    r.marked, r.marked == 0 ? 0.0 : r.psnrMin));
        }
        return sb.toString();
    }

    static String json(List<PhantomResult> results, int copies) {
        StringBuilder sb = new StringBuilder("{\"copies\":").append(copies).append(",\"phantoms\":[");
        for (int i = 0; i < results.size(); i++) {
            PhantomResult r = results.get(i);
            if (i > 0) sb.append(',');
            sb.append(String.format(Locale.ROOT,
                    "{\"name\":\"%s\",\"marked\":%d,\"refused\":%d,\"psnrMean\":%.4f,\"psnrMin\":%.4f,"
                            + "\"unmarkedFalsePositiveRate\":%.6f,\"scenarios\":[",
                    r.name, r.marked, r.refused, r.psnrMean(), r.marked == 0 ? 0.0 : r.psnrMin,
                    r.unmarkedFalsePositiveRate()));
            int k = 0;
            for (Scenario s : r.scenarios.values()) {
                if (k++ > 0) sb.append(',');
                sb.append(String.format(Locale.ROOT,
                        "{\"name\":\"%s\",\"bitRecovery\":%.6f,\"attribution\":%.6f,\"falsePositiveRate\":%.6f}",
                        s.name, s.recovery(), s.attribution(), s.falsePositiveRate()));
            }
            sb.append("]}");
        }
        return sb.append("]}").toString();
    }
}
