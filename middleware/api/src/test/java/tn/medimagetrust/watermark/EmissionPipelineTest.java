package tn.medimagetrust.watermark;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.FingerprintService;

/** Chaîne complète sur fantôme : émission (marquage et signature de W), puis vérification de la copie. */
class EmissionPipelineTest {

    private CryptoService cryptoService;
    private Map<Integer, PublicKeyStatusRegistry.KeyMetadata> registryMap;
    private WatermarkService watermarkService;

    @BeforeEach
    void setUp() {
        InMemoryKeyProvider keyProvider = new InMemoryKeyProvider();
        keyProvider.registerNewKek(1);
        cryptoService = new CryptoService(keyProvider);
        registryMap = new HashMap<>();
        registryMap.put(1, new PublicKeyStatusRegistry.KeyMetadata(
                1, 100, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), null,
                PublicKeyStatusRegistry.KeyStatus.ACTIVE, cryptoService.publicKey(1)));
        watermarkService = new WatermarkService(cryptoService, kid -> Optional.ofNullable(registryMap.get(kid)));
    }

    private static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16)
                .putLong(id.getMostSignificantBits())
                .putLong(id.getLeastSignificantBits())
                .array();
    }

    private byte[] fCommitOf(UUID emissionId, UUID recipientId) {
        FingerprintService fp = FingerprintService.forKid(cryptoService, 1);
        byte[] imageId = uuidBytes(UUID.fromString("00000000-0000-0000-0000-000000000001"));
        return fp.prepare(imageId, uuidBytes(emissionId), recipientId.toString()).fCommit();
    }

    private record Emission(UUID emissionId, byte[] fCommit, PipelineSupport.Marked marked) {}

    /** Émission complète : les condensats viennent de la session d'embedding, W est signé avec le kid 1. */
    private Emission emettre() {
        UUID emissionId = UUID.randomUUID();
        byte[] fCommit = fCommitOf(emissionId, UUID.randomUUID());
        byte[] s = new byte[64];
        new Random(7).nextBytes(s);
        PipelineSupport.Marked marked = PipelineSupport.mark(PipelineSupport.normalImage(), s, 1L,
                (roi, mask, sd) -> watermarkService.generateWatermark(
                        1, 100, emissionId, Instant.parse("2026-11-24T10:00:00Z"), FlowType.RESEARCH,
                        roi, mask, sd, fCommit));
        return new Emission(emissionId, fCommit, marked);
    }

    @Test
    void copieMarqueeEstAcceptee() {
        Emission e = emettre();
        VerificationResult r = watermarkService.verifyCopy(e.marked().marked(), e.marked().effectiveBits());
        assertTrue(r.valid());
        assertEquals(VerificationReason.CONFORME, r.reason());
        VerifiedEmission v = r.emission().orElseThrow();
        assertEquals(e.emissionId(), v.emissionId());
        assertEquals(100, v.issuerId());
        assertEquals(FlowType.RESEARCH, v.flow());
        assertArrayEquals(e.fCommit(), v.fCommit());
    }

    /** B_eff hors plage : le détecteur refuse, la copie est rejetée (échec fermé). */
    @Test
    void effectiveBitsHorsPlageEstRefuse() {
        Emission e = emettre();
        for (int faux : new int[] {0, 1, 99}) {
            VerificationResult r = watermarkService.verifyCopy(e.marked().marked(), faux);
            assertFalse(r.valid());
            assertEquals(VerificationReason.PREUVE_ABSENTE, r.reason());
            assertTrue(r.emission().isEmpty());
        }
    }

    /** Un B_eff valide mais différent ne peut jamais faire accepter une autre identité que celle signée. */
    @Test
    void effectiveBitsDifferentNeDonneJamaisUneAutreIdentite() {
        Emission e = emettre();
        for (int b = 8; b <= 16; b++) {
            VerificationResult r = watermarkService.verifyCopy(e.marked().marked(), b);
            if (r.valid()) {
                assertEquals(e.emissionId(), r.emission().orElseThrow().emissionId());
                assertArrayEquals(e.fCommit(), r.emission().orElseThrow().fCommit());
            }
        }
    }

    @Test
    void imageNonMarqueeEstRefusee() {
        Emission e = emettre();
        PixelImage original = e.marked().original();
        VerificationResult r = watermarkService.verifyCopy(original, e.marked().effectiveBits());
        assertFalse(r.valid());
        assertTrue(r.emission().isEmpty());
    }

    @Test
    void cleRetireeDuRegistreRefuseLaCopie() {
        Emission e = emettre();
        registryMap.remove(1);
        VerificationResult r = watermarkService.verifyCopy(e.marked().marked(), e.marked().effectiveBits());
        assertFalse(r.valid());
        assertEquals(VerificationReason.CLE_INCONNUE, r.reason());
    }

    @Test
    void copieNulleEstRefusee() {
        assertEquals(VerificationReason.PREUVE_ABSENTE, watermarkService.verifyCopy(null, 12).reason());
    }
}