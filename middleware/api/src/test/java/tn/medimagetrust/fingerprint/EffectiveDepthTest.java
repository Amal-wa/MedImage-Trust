package tn.medimagetrust.fingerprint;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.FBlockReader;
import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PixelImage;

/**
 * Profondeur effective B_eff (prompt 12) : définition, remplissage ignoré, bornes ; B_eff vient du registre, et une
 * valeur fausse fournie par l'appelant fait échouer l'attribution.
 */
@Tag("SEC-D04")
@DisplayName("Profondeur effective B_eff : calcul sur l'original, lecture depuis le registre")
class EffectiveDepthTest {
    private static final long TEST_SEED_BEFF = 0x42454646L;

    /** Image 512 × 512 de profondeur {@code bits} dont les valeurs vont exactement de {@code lo} à {@code hi}. */
    static PixelImage ramp(int bits, int lo, int hi) {
        int n = 512 * 512;
        int[] px = new int[n];
        for (int i = 0; i < n; i++) px[i] = lo + (int) ((long) i * (hi - lo) / (n - 1));
        return PixelImage.fromInts(512, 512, bits, Photometric.MONOCHROME2, px, false, false);
    }

    @Test
    @DisplayName("B_eff = max(8, ceil(log2(vmax − vmin + 1))) : 0–2 077 → 12, 1–557 → 10, 0–226 → 8, pleine plage 16 bits → 16")
    void effectiveBitsFollowsTheRange() {
        assertEquals(12, ramp(16, 0, 2077).effectiveBits());
        assertEquals(10, ramp(16, 1, 557).effectiveBits());
        assertEquals(8, ramp(12, 0, 226).effectiveBits());
        assertEquals(16, ramp(16, 0, 65535).effectiveBits());
        // Bornes : au moins 8, au plus BitsStored ; plage d'exactement 2^k valeurs → k bits.
        assertEquals(8, ramp(12, 100, 103).effectiveBits());
        assertEquals(8, ramp(8, 0, 255).effectiveBits());
        assertEquals(12, ramp(12, 0, 4095).effectiveBits());
        assertEquals(10, ramp(12, 0, 1023).effectiveBits());
        assertEquals(11, ramp(12, 0, 1024).effectiveBits());
    }

    @Test
    @DisplayName("Remplissage ignoré : remplissage à −2000 (représentation signée décalée), plage utile de 10 bits → 10")
    void paddingIsIgnored() {
        // Domaine de l'embedding d'un original signé de 16 bits : valeur stockée + 32 768.
        int offset = 1 << 15;
        int n = 512 * 512;
        int[] px = new int[n];
        for (int i = 0; i < n; i++) {
            int r = i / 512;
            px[i] = r < 64 ? offset - 2000 : offset + (int) ((long) i * 1000 / (n - 1));
        }
        PixelImage img = PixelImage.fromInts(512, 512, 16, Photometric.MONOCHROME2, px, false, false);
        assertEquals(12, img.effectiveBits(), "sans déclaration, le remplissage compte dans la plage");
        assertEquals(10, img.withPixelPaddingValue(offset - 2000).effectiveBits());
        assertEquals(10, img.withPixelPaddingRange(offset - 2000, offset - 1990).effectiveBits());
        // Image entièrement de remplissage : 8.
        int[] all = new int[n];
        java.util.Arrays.fill(all, 7);
        assertEquals(8, PixelImage.fromInts(512, 512, 12, Photometric.MONOCHROME2, all, false, false)
                .withPixelPaddingValue(7).effectiveBits());
    }

    @Test
    @DisplayName("Fantômes : B_eff = BitsStored sauf quand la dynamique réelle est plus étroite (normal 12 bits → 11)")
    void phantomEffectiveBits() {
        assertEquals(11, Phantoms.build(Phantoms.normalSpec(), TEST_SEED_BEFF).image().effectiveBits());
        assertEquals(8, Phantoms.build(new Phantoms.Spec(512, 512, 8, Photometric.MONOCHROME2, 30, 3, 153, 12, 256,
                256, 150, 190), TEST_SEED_BEFF).image().effectiveBits());
    }

    @Test
    @DisplayName("B_eff du registre : vrai destinataire accusé ; B_eff faux fourni par l'appelant (BitsStored ou 8) → échec")
    void wrongEffectiveBitsMakesAttributionFail() {
        Random rnd = new Random(TEST_SEED_BEFF);
        byte[] key = new byte[32];
        rnd.nextBytes(key); // clé K_F de test, jamais utilisée en production
        FingerprintService service = new FingerprintService(new HmacSha256Prf(key));
        List<String> recipients = new ArrayList<>();
        for (int i = 0; i < 64; i++) recipients.add("recipient-" + i);
        byte[] imageId = new byte[16];
        byte[] emissionId = new byte[16];
        rnd.nextBytes(imageId);
        rnd.nextBytes(emissionId);

        // Conteneur 12 bits, dynamique réelle de 10 bits : fond vers 100, corps vers 800.
        PixelImage original = Phantoms.build(new Phantoms.Spec(512, 512, 12, Photometric.MONOCHROME2, 100, 20, 800,
                80, 256, 256, 150, 190), TEST_SEED_BEFF).image();
        EmbeddingSession session = EmbeddingSession.open(original);
        byte[] maskDigest = session.maskDigest();
        service.embed(session.fChannel(), maskDigest, service.prepare(imageId, emissionId, "recipient-5"));
        byte[] s = new byte[64];
        byte[] w = new byte[208];
        rnd.nextBytes(s);
        rnd.nextBytes(w);
        session.writeS(s);
        session.writeW(w);
        EmbeddingResult emission = session.finish();
        assertEquals(12, emission.bitsStored());
        assertEquals(10, emission.effectiveBits());

        AttributionReport right = service.analyze(imageId,
                FBlockReader.of(emission.image(), session.partitions(), emission.effectiveBits()), maskDigest,
                recipients, Optional.empty());
        assertEquals(AttributionReport.Verdict.ACCUSED, right.verdict());
        assertEquals("recipient-5", right.accused().get(0).recipientId());

        for (int wrong : new int[] {emission.bitsStored(), 8}) {
            AttributionReport report = service.analyze(imageId,
                    FBlockReader.of(emission.image(), session.partitions(), wrong), maskDigest, recipients,
                    Optional.empty());
            assertFalse(report.accused().stream().anyMatch(a -> a.recipientId().equals("recipient-5")),
                    "vrai destinataire encore accusé avec un B_eff faux");
            assertFalse(report.accused().stream().anyMatch(a -> !a.recipientId().equals("recipient-5")),
                    "innocent accusé avec un B_eff faux");
        }
    }
}
