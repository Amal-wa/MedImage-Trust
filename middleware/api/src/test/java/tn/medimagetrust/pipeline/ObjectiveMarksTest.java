package tn.medimagetrust.pipeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.bench.Corpus;
import tn.medimagetrust.bench.ObjectiveReport;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;
import tn.medimagetrust.crypto.KeyProvider;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Digests;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.FBlockReader;
import tn.medimagetrust.embedding.LsbChannel;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.CollusionSimulator;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.stego.StegoException;
import tn.medimagetrust.stego.StegoService;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;
import tn.medimagetrust.watermark.VerificationReason;
import tn.medimagetrust.watermark.WatermarkService;

/** Banc des objectifs : O3 à O6, sur les images marquables du corpus réel et des fantômes, graines fixes. */
@Tag("objectifs")
@DisplayName("Objectifs O3 à O6 : écarts, lien patient, preuve signée, collusions")
class ObjectiveMarksTest {
    private static final int KID = 1;
    private static final int RECIPIENTS = 64;
    private static final int MARKABLE_IMAGES = 20;
    private static final int BLOCK = EmbeddingProfile.BLOCK;

    private final Map<Integer, PublicKeyStatusRegistry.KeyMetadata> registry = new HashMap<>();
    private CryptoService crypto;
    private EmissionChain chain;

    @BeforeEach
    void prepare() {
        // Clé de test fixe : positions et codes F, donc écarts et attributions, identiques à chaque passage.
        byte[] kek = new byte[32];
        new Random(20260104).nextBytes(kek);
        crypto = new CryptoService(new KeyProvider() {
            @Override
            public int activeKid() {
                return KID;
            }

            @Override
            public SecretKey kek(int kid) {
                if (kid != KID) {
                    throw new IllegalArgumentException("kid inconnu");
                }
                return new SecretKeySpec(kek, "AES");
            }
        });
        key(PublicKeyStatusRegistry.KeyStatus.ACTIVE, null);
        chain = new EmissionChain(crypto, new WatermarkService(crypto, kid -> Optional.ofNullable(registry.get(kid))), KID);
    }

    private void key(PublicKeyStatusRegistry.KeyStatus status, Instant revokedAt) {
        registry.put(KID, new PublicKeyStatusRegistry.KeyMetadata(KID, EmissionChain.ISSUER, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), revokedAt, status, crypto.publicKey(KID)));
    }

    private static byte[] reference(long seed) {
        byte[] r = new byte[StegoService.FOLDER_REFERENCE_BYTES];
        new Random(seed).nextBytes(r);
        return r;
    }

    private static byte[] imageId(long n) {
        return EmissionChain.uuidBytes(new UUID(0x4F42L, n));
    }

    /** Fantôme 512 × 512 : fond à 12 % de la dynamique, corps à 60 %. */
    private static byte[] phantom(int bits, long seed) {
        int max = (1 << bits) - 1;
        return DicomPipelineSupport.fichier(Phantoms.build(new Phantoms.Spec(512, 512, bits, Photometric.MONOCHROME2,
                max * 12 / 100, Math.max(1, max / 64), max * 60 / 100, Math.max(1, max / 20), 256, 256, 150, 190), seed).image());
    }

    private static List<Corpus.Image> images() throws Exception {
        List<Corpus.Image> images = Corpus.markables();
        assertEquals(MARKABLE_IMAGES, images.size(), "images marquables du manifeste");
        return images;
    }

    private static int first(Partitions p, int block) {
        return (block / p.blockCols()) * BLOCK * p.cols() + (block % p.blockCols()) * BLOCK;
    }

    private static PixelImage with(PixelImage image, char[] pixels) {
        return new PixelImage(image.rows(), image.cols(), image.bitsStored(), image.photometric(), pixels, false, false);
    }

    // ---------------------------------------------------------------------------------------------- O3

    /** Écarts maximaux d'un groupe d'images. */
    private static final class Gaps {
        int copies;
        int w;
        int s;
        int f;
        int fBound;
        int roi;
        int otherRoni;
        double psnr = Double.POSITIVE_INFINITY;

        void add(PixelImage original, EmissionChain.Copy copy) {
            Partitions p = copy.partitions();
            int[] zone = new int[original.pixelCount()]; // 0 ROI, 1 W, 2 S, 3 classe F
            int[][] sets = {p.wBlocks(), p.sBlocks(), p.fBlocks()};
            for (int z = 0; z < sets.length; z++) {
                for (int block : sets[z]) {
                    for (int r = 0; r < BLOCK; r++) {
                        int start = first(p, block) + r * p.cols();
                        Arrays.fill(zone, start, start + BLOCK, z + 1);
                    }
                }
            }
            int[] worst = new int[4];
            double squares = 0;
            for (int i = 0; i < zone.length; i++) {
                int gap = Math.abs(original.pixel(i) - copy.image().pixel(i));
                worst[zone[i]] = Math.max(worst[zone[i]], gap);
                squares += (double) gap * gap;
            }
            copies++;
            roi = Math.max(roi, worst[0]);
            w = Math.max(w, worst[1]);
            s = Math.max(s, worst[2]);
            f = Math.max(f, worst[3]);
            int bits = original.effectiveBits();
            fBound = EmbeddingProfile.maxFDeviation(bits);
            double peak = (1 << bits) - 1;
            psnr = Math.min(psnr, 10 * Math.log10(peak * peak * zone.length / squares));
        }
    }

    @Test
    @Tag("O3")
    @Tag("AC03")
    @Tag("SEC-M03")
    @DisplayName("200 copies : ROI identique, écarts de W, S et F mesurés à part, PSNR sur la dynamique réelle")
    void gapsByPartition() throws Exception {
        Map<String, Gaps> groups = new TreeMap<>();
        for (Corpus.Image image : images()) {
            byte[] file = image.bytes();
            measure(groups, "corpus " + image.name().substring(0, 2).toUpperCase(Locale.ROOT), file);
        }
        for (int bits : new int[] {8, 10, 12, 14, 16}) {
            for (int seed = 0; seed < 4; seed++) {
                measure(groups, "fantôme", phantom(bits, seed));
            }
        }
        StringBuilder rows = new StringBuilder("""
                État : contredit, écart documenté. L'objectif demande 1 partout ; la marque F a sa propre borne.

                | Images | Copies | ROI | W | S | F | Borne F | PSNR minimal |
                |---|---|---|---|---|---|---|---|
                """);
        groups.forEach((name, g) -> rows.append(String.format(Locale.FRENCH, "| %s | %d | %d | %d | %d | %d | %d | %.1f dB |%n", name,
                g.copies, g.roi, g.w, g.s, g.f, g.fBound, g.psnr)));
        ObjectiveReport.write("O3", "O3 : écarts par partition, en valeurs stockées", rows.toString());
        assertEquals(200, groups.values().stream().mapToInt(g -> g.copies).sum());
        groups.forEach((name, g) -> {
            assertEquals(0, g.roi, name + " : ROI");
            assertTrue(g.w <= 1 && g.s <= 1, name + " : W et S");
            assertTrue(g.f <= g.fBound, name + " : F");
            assertTrue(g.psnr >= EmbeddingProfile.MIN_PSNR_DB, name + " : PSNR");
        });
    }

    private void measure(Map<String, Gaps> groups, String family, byte[] file) throws Exception {
        PixelImage original = EmissionChain.read(file).image();
        Gaps gaps = groups.computeIfAbsent(String.format("%s, %2d bits utiles", family, original.effectiveBits()), k -> new Gaps());
        for (int n = 0; n < 5; n++) {
            gaps.add(original, chain.emit(file, imageId(n), "destinataire-" + n, reference(n)));
        }
    }

    // ---------------------------------------------------------------------------------------------- O4

    @Test
    @Tag("O4")
    @Tag("SEC-D01")
    @DisplayName("20 copies d'images réelles : référence exacte avec la clé ; rien sans elle, ni avec une autre")
    void patientLink() throws Exception {
        InMemoryKeyProvider other = new InMemoryKeyProvider();
        other.registerNewKek(KID);
        InMemoryKeyProvider none = new InMemoryKeyProvider();
        none.registerNewKek(KID + 1);
        int right = 0;
        int leaks = 0;
        int n = 0;
        for (Corpus.Image image : images()) {
            EmissionChain.Copy copy = chain.emit(image.bytes(), imageId(n), "destinataire", reference(900 + n));
            n++;
            right += Arrays.equals(copy.reference(), extract(crypto, copy).orElse(null)) ? 1 : 0;
            leaks += extract(new CryptoService(other), copy).isPresent() ? 1 : 0;
            leaks += extract(new CryptoService(none), copy).isPresent() ? 1 : 0;
        }
        ObjectiveReport.write("O4", "O4 : lien patient", """
                | Mesure | Résultat |
                |---|---|
                | Référence exacte, avec la clé | %s |
                | Référence rendue sans la clé, ou avec une autre | %s |
                """.formatted(ObjectiveReport.rate(right, n), ObjectiveReport.rate(leaks, 2 * n)));
        assertEquals(n, right);
        assertEquals(0, leaks);
    }

    private static Optional<byte[]> extract(CryptoService keys, EmissionChain.Copy copy) {
        try {
            return Optional.of(new StegoService(keys).extract(copy.image(), copy.partitions(),
                    EmissionChain.uuidBytes(copy.emissionId()), EmissionChain.ISSUER, KID, StegoService.TOKEN_S_VERSION)
                    .folderReference());
        } catch (StegoException e) {
            return Optional.empty();
        }
    }

    // ---------------------------------------------------------------------------------------------- O5

    /** Falsification d'une copie et motif attendu. */
    private record Forgery(String name, VerificationReason expected, Maker maker) {
        interface Maker {
            PixelImage make(EmissionChain.Copy copy, EmissionChain.Copy other, Random rnd);
        }
    }

    private static PixelImage forgedProof(EmissionChain.Copy copy, java.util.function.UnaryOperator<byte[]> change) {
        byte[] w = LsbChannel.reader(copy.image(), copy.partitions()).readW();
        return PipelineSupport.withW(copy.image(), copy.partitions(), change.apply(w));
    }

    private static PixelImage roiPixel(EmissionChain.Copy copy, Random rnd) {
        char[] pixels = copy.image().pixels();
        int i;
        do {
            i = rnd.nextInt(pixels.length);
        } while (copy.profile().inRoni(i) || pixels[i] == 0);
        pixels[i]--;
        return with(copy.image(), pixels);
    }

    /** Un des derniers blocs du fond prend la valeur du corps : le masque recalculé change. */
    private static PixelImage maskEdge(EmissionChain.Copy copy, Random rnd) {
        Partitions p = copy.partitions();
        int[] blocks = p.fBlocks();
        int start = first(p, blocks[blocks.length - 1 - rnd.nextInt(5)]);
        char[] pixels = copy.image().pixels();
        for (int r = 0; r < BLOCK; r++) {
            Arrays.fill(pixels, start + r * p.cols(), start + r * p.cols() + BLOCK, (char) 2500);
        }
        return with(copy.image(), pixels);
    }

    private static final List<Forgery> FORGERIES = List.of(
            new Forgery("pixel de la ROI", VerificationReason.ROI_MODIFIEE, (c, o, r) -> roiPixel(c, r)),
            new Forgery("bord du masque", VerificationReason.MASQUE_MODIFIE, (c, o, r) -> maskEdge(c, r)),
            new Forgery("partition S échangée", VerificationReason.PARTITION_S_MODIFIEE, (c, o, r) -> PipelineSupport.withS(
                    c.image(), c.partitions(), LsbChannel.reader(o.image(), o.partitions()).readS())),
            new Forgery("signature tronquée", VerificationReason.SIGNATURE_INVALIDE, (c, o, r) -> forgedProof(c, w -> {
                Arrays.fill(w, 176, 208, (byte) 0);
                return w;
            })),
            new Forgery("signature modifiée", VerificationReason.SIGNATURE_INVALIDE, (c, o, r) -> forgedProof(c, w -> {
                w[144 + r.nextInt(64)] ^= (byte) (1 << r.nextInt(8));
                return w;
            })),
            new Forgery("numéro de clé inconnu", VerificationReason.CLE_INCONNUE, (c, o, r) -> forgedProof(c, w -> {
                w[2] ^= 0x7F;
                return w;
            })),
            new Forgery("preuve supprimée", VerificationReason.PREUVE_ABSENTE, (c, o, r) -> forgedProof(c, w -> new byte[w.length])),
            new Forgery("clé révoquée", VerificationReason.CLE_EXPIREE_OU_REVOQUEE, (c, o, r) -> c.image()));

    @Test
    @Tag("O5")
    @Tag("SEC-D03")
    @DisplayName("50 copies valides acceptées ; 200 falsifications de 8 types, toutes refusées avec le bon motif")
    void signedProof() throws Exception {
        List<byte[]> files = new ArrayList<>();
        for (Corpus.Image image : images()) {
            files.add(image.bytes());
        }
        for (int i = files.size(); i < 50; i++) {
            files.add(phantom(8 + 2 * (i % 4), 100 + i));
        }
        int valid = 0;
        for (int i = 0; i < files.size(); i++) {
            EmissionChain.Copy copy = chain.emit(files.get(i), imageId(i), "destinataire-" + i, reference(i));
            valid += chain.verify(copy.file()).watermark().valid() ? 1 : 0;
        }

        List<EmissionChain.Copy> copies = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            copies.add(chain.emit(phantom(12, 500 + i), imageId(5000 + i), "cible-" + i, reference(i)));
        }
        Random rnd = new Random(20260105);
        Map<String, Integer> right = new LinkedHashMap<>();
        for (Forgery forgery : FORGERIES) {
            boolean revoked = forgery.expected() == VerificationReason.CLE_EXPIREE_OU_REVOQUEE;
            if (revoked) {
                key(PublicKeyStatusRegistry.KeyStatus.REVOKED, Instant.parse("2026-12-01T00:00:00Z"));
            }
            for (int i = 0; i < copies.size(); i++) {
                EmissionChain.Copy copy = copies.get(i);
                PixelImage forged = forgery.maker().make(copy, copies.get((i + 1) % copies.size()), rnd);
                var verdict = chain.verify(EmissionChain.patchFile(copy, forged)).watermark();
                right.merge(forgery.name(), !verdict.valid() && verdict.reason() == forgery.expected() ? 1 : 0, Integer::sum);
            }
        }
        int total = FORGERIES.size() * copies.size();
        int refused = right.values().stream().mapToInt(Integer::intValue).sum();
        StringBuilder rows = new StringBuilder("| Mesure | Résultat |\n|---|---|\n");
        rows.append("| Copies valides acceptées | ").append(ObjectiveReport.rate(valid, files.size())).append(" |\n");
        rows.append("| Falsifications refusées avec le bon motif | ").append(ObjectiveReport.rate(refused, total)).append(" |\n");
        right.forEach((name, k) -> rows.append("| ").append(name).append(" | ").append(k).append(" / 25 |\n"));
        ObjectiveReport.write("O5", "O5 : preuve signée", rows.toString());
        assertEquals(50, files.size());
        assertEquals(files.size(), valid);
        assertEquals(200, total);
        assertEquals(total, refused, right.toString());
    }

    // ---------------------------------------------------------------------------------------------- O6

    @Test
    @Tag("O6")
    @Tag("SEC-D04")
    @DisplayName("3 000 collusions simulées par stratégie ; 100 collusions de deux vraies copies, analysées parmi 64 destinataires")
    void collusions() throws Exception {
        StringBuilder rows = new StringBuilder("""
                | Essais | Au moins un complice désigné | Un innocent désigné |
                |---|---|---|
                """);
        List<CollusionSimulator.StrategyResult> simulated = new CollusionSimulator().run(CollusionSimulator.Config.defaults());
        for (var r : simulated) {
            rows.append("| simulation ").append(r.strategy()).append(" | ")
                    .append(ObjectiveReport.rate(r.detectedAtLeastOne(), r.trials())).append(" | ")
                    .append(ObjectiveReport.rate(r.falseAccusationTrials(), r.trials())).append(" |\n");
        }

        List<Corpus.Image> images = images();
        List<String> recipients = new ArrayList<>();
        for (int i = 0; i < RECIPIENTS; i++) {
            recipients.add("destinataire-" + i);
        }
        FingerprintService service = FingerprintService.forKid(crypto, KID);
        Random rnd = new Random(20260106);
        int detected = 0;
        int innocent = 0;
        for (int t = 0; t < 100; t++) {
            byte[] file = images.get(t % images.size()).bytes();
            int first = rnd.nextInt(RECIPIENTS);
            int second = (first + 1 + rnd.nextInt(RECIPIENTS - 1)) % RECIPIENTS;
            EmissionChain.Copy a = chain.emit(file, imageId(t), recipients.get(first), reference(1));
            EmissionChain.Copy b = chain.emit(file, imageId(t), recipients.get(second), reference(2));
            var report = service.analyze(imageId(t), FBlockReader.of(mix(a, b, rnd), a.partitions(),
                    EmissionChain.read(file).image().effectiveBits()), Digests.maskDigest(a.profile()), recipients, Optional.empty());
            Set<String> accused = new HashSet<>();
            report.accused().forEach(x -> accused.add(x.recipientId()));
            boolean found = accused.remove(recipients.get(first)) | accused.remove(recipients.get(second));
            detected += found ? 1 : 0;
            innocent += accused.isEmpty() ? 0 : 1;
        }
        rows.append("| images réelles, bloc par bloc | ").append(ObjectiveReport.rate(detected, 100)).append(" | ")
                .append(ObjectiveReport.rate(innocent, 100)).append(" |\n");
        ObjectiveReport.write("O6", "O6 : collusions de deux destinataires", rows.toString());
        for (var r : simulated) {
            assertEquals(3000, r.trials());
            assertEquals(0, r.falseAccusationTrials(), r.strategy().toString());
            assertTrue(r.detectionRate() >= 0.99, r.strategy().toString());
        }
        assertEquals(0, innocent);
        assertTrue(detected >= 90, detected + " / 100");
    }

    /** Chaque bloc de la classe F est pris chez l'un ou l'autre complice. */
    private static PixelImage mix(EmissionChain.Copy a, EmissionChain.Copy b, Random rnd) {
        PixelImage left = a.image();
        int[] values = new int[left.pixelCount()];
        for (int i = 0; i < values.length; i++) {
            values[i] = left.pixel(i);
        }
        Partitions p = a.partitions();
        for (int block : p.fBlocks()) {
            if (rnd.nextBoolean()) {
                for (int r = 0; r < BLOCK; r++) {
                    for (int c = 0; c < BLOCK; c++) {
                        int i = first(p, block) + r * p.cols() + c;
                        values[i] = b.image().pixel(i);
                    }
                }
            }
        }
        return PixelImage.filled(left.rows(), left.cols(), left.bitsStored(), left.photometric(),
                left.signed() || b.image().signed(), false, false, writer -> {
                    for (int i = 0; i < values.length; i++) {
                        writer.put(i, values[i]);
                    }
                });
    }
}
