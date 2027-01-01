package tn.medimagetrust.watermark;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashMap;
import tn.medimagetrust.embedding.Digests;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;
import java.nio.ByteBuffer;
import java.util.Arrays;
import tn.medimagetrust.fingerprint.FingerprintService;
class WatermarkServiceTest {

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
        /** Condensat de 32 octets quelconque, pour tester le format de W (les vrais calculs sont dans Digests). */
    private byte[] digestOf(String text) {
        return cryptoService.digest(text.getBytes(StandardCharsets.UTF_8));
    }
        /** Le fCommit vient de fingerprint, seule source de ce calcul. */
    private byte[] fCommitOf(UUID emissionId, UUID recipientId) {
        FingerprintService fp = FingerprintService.forKid(cryptoService, 1);
        byte[] imageId = uuidBytes(UUID.fromString("00000000-0000-0000-0000-000000000001"));
        return fp.prepare(imageId, uuidBytes(emissionId), recipientId.toString()).fCommit();
    }

    /** UUID sur 16 octets gros-boutiste (même encodage que fingerprint). */
    private static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16)
                .putLong(id.getMostSignificantBits())
                .putLong(id.getLeastSignificantBits())
                .array();
    }

    @Test
    void validWatermarkIsAccepted() {
        UUID emissionId = UUID.randomUUID();
        UUID recipientId = UUID.randomUUID();
        Instant issuedAt = Instant.parse("2026-11-24T10:00:00Z");

        byte[] roiDigest = digestOf("roi-pixels");
        byte[] maskDigest = digestOf("mask-original");
        byte[] sDigest = Digests.sDigest(new byte[64]);
        byte[] fCommit = fCommitOf(emissionId, recipientId);

        byte[] w = watermarkService.generateWatermark(
                1, 100, emissionId, issuedAt, FlowType.CLINICAL, roiDigest, maskDigest, sDigest, fCommit);

        assertEquals(208, w.length);
        VerificationResult res = watermarkService.verifyWatermark(w, roiDigest, maskDigest, sDigest);
        assertTrue(res.valid());
        assertEquals(VerificationReason.CONFORME, res.reason());
        assertEquals(emissionId, res.payload().emissionId());
    }

    @Test
    void detectsModifiedRoiMaskPartitionSAndSignature() {
        UUID emissionId = UUID.randomUUID();
        UUID recipientId = UUID.randomUUID();
        Instant issuedAt = Instant.parse("2026-11-24T10:00:00Z");

        byte[] roiDigest = digestOf("roi-original");
        byte[] maskDigest = digestOf("mask-original");
        byte[] sDigest = Digests.sDigest(new byte[64]);
        byte[] fCommit = fCommitOf(emissionId, recipientId);

        byte[] w = watermarkService.generateWatermark(
                1, 100, emissionId, issuedAt, FlowType.CLINICAL, roiDigest, maskDigest, sDigest, fCommit);

        // 1. Preuve absente / tronquée
        assertEquals(VerificationReason.PREUVE_ABSENTE,
                watermarkService.verifyWatermark(new byte[100], roiDigest, maskDigest, sDigest).reason());

        // 2. Signature altérée d'1 bit
        byte[] tamperedSig = w.clone();
        tamperedSig[200] ^= 0x01;
        assertEquals(VerificationReason.SIGNATURE_INVALIDE,
                watermarkService.verifyWatermark(tamperedSig, roiDigest, maskDigest, sDigest).reason());

        // 3. Masque RONI modifié
        byte[] alteredMaskDigest = digestOf("mask-altered");
        assertEquals(VerificationReason.MASQUE_MODIFIE,
                watermarkService.verifyWatermark(w, roiDigest, alteredMaskDigest, sDigest).reason());

        // 4. Pixel de la ROI modifié
        byte[] alteredRoiDigest = digestOf("roi-altered");
        assertEquals(VerificationReason.ROI_MODIFIEE,
                watermarkService.verifyWatermark(w, alteredRoiDigest, maskDigest, sDigest).reason());

        // 5. Partition S échangée
        byte[] otherS = new byte[64];
        otherS[0] = 0x42;
        byte[] alteredSDigest = Digests.sDigest(otherS);
        assertEquals(VerificationReason.PARTITION_S_MODIFIEE,
                watermarkService.verifyWatermark(w, roiDigest, maskDigest, alteredSDigest).reason());

        // 6. Clé révoquée
        registryMap.put(1, new PublicKeyStatusRegistry.KeyMetadata(
                1, 100, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), Instant.parse("2026-11-01T00:00:00Z"),
                PublicKeyStatusRegistry.KeyStatus.REVOKED, cryptoService.publicKey(1)));
        assertEquals(VerificationReason.CLE_EXPIREE_OU_REVOQUEE,
                watermarkService.verifyWatermark(w, roiDigest, maskDigest, sDigest).reason());
    }

    @Test
    void fCommitDeWEstCeluiDeFingerprint() {
        UUID emissionId = UUID.randomUUID();
        UUID destinataireA = UUID.randomUUID();
        UUID destinataireB = UUID.randomUUID();
        byte[] roiDigest = digestOf("roi");
        byte[] maskDigest = digestOf("mask");
        byte[] sDigest = Digests.sDigest(new byte[64]);

        byte[] fCommitA = fCommitOf(emissionId, destinataireA);
        byte[] w = watermarkService.generateWatermark(
                1, 100, emissionId, Instant.parse("2026-11-24T10:00:00Z"), FlowType.CLINICAL,
                roiDigest, maskDigest, sDigest, fCommitA);

        VerificationResult res = watermarkService.verifyWatermark(w, roiDigest, maskDigest, sDigest);
        assertTrue(res.valid());
        // Le fCommit porté par W est exactement celui de fingerprint.
        assertArrayEquals(fCommitA, res.payload().fCommit());
        // Un autre destinataire donne un autre fCommit.
        assertFalse(Arrays.equals(fCommitA, fCommitOf(emissionId, destinataireB)));
    }
        /** W signé avec le kid 1, condensats fixes (les vrais calculs sont dans Digests). */
    private byte[] makeW(Instant issuedAt) {
        UUID emissionId = UUID.randomUUID();
        return watermarkService.generateWatermark(
                1, 100, emissionId, issuedAt, FlowType.CLINICAL,
                digestOf("roi"), digestOf("mask"), Digests.sDigest(new byte[64]),
                fCommitOf(emissionId, UUID.randomUUID()));
    }

    private VerificationResult verifier(WatermarkService service, byte[] w) {
        return service.verifyWatermark(w, digestOf("roi"), digestOf("mask"), Digests.sDigest(new byte[64]));
    }

    private void remplacerCle(Instant validTo, Instant revokedAt, PublicKeyStatusRegistry.KeyStatus statut) {
        registryMap.put(1, new PublicKeyStatusRegistry.KeyMetadata(
                1, 100, Instant.parse("2026-01-01T00:00:00Z"), validTo, revokedAt, statut,
                cryptoService.publicKey(1)));
    }

    @Test
    void verificationAvecLaSeuleClePubliqueDuRegistre() {
        byte[] w = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        // Vérificateur sans aucune KEK : il ne connaît que la clé publique du registre.
        CryptoService sansKek = new CryptoService(new InMemoryKeyProvider());
        WatermarkService verifieur = new WatermarkService(sansKek, kid -> Optional.ofNullable(registryMap.get(kid)));
        assertTrue(verifier(verifieur, w).valid());
    }

    @Tag("SEC-K05")
    @Test
    void kidInconnuEstRefuse() {
        byte[] w = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        registryMap.clear();
        assertEquals(VerificationReason.CLE_INCONNUE, verifier(watermarkService, w).reason());
    }

    /**
     * W annonce le kid 1 mais est signé, correctement, par la clé du kid 2. La signature est valide pour le kid 2,
     * pas pour la clé publique que le registre associe au kid 1 : refus.
     */
    @Test
    void signatureValideMaisDUnAutreKidEstRefusee() {
        InMemoryKeyProvider deuxCles = new InMemoryKeyProvider();
        deuxCles.registerNewKek(1);
        deuxCles.registerNewKek(2);
        CryptoService crypto = new CryptoService(deuxCles);
        Map<Integer, PublicKeyStatusRegistry.KeyMetadata> registre = new HashMap<>();
        for (int kid : new int[] {1, 2}) {
            registre.put(kid, new PublicKeyStatusRegistry.KeyMetadata(kid, 100, Instant.parse("2026-01-01T00:00:00Z"),
                    Instant.parse("2027-01-01T00:00:00Z"), null, PublicKeyStatusRegistry.KeyStatus.ACTIVE,
                    crypto.publicKey(kid)));
        }
        WatermarkService service = new WatermarkService(crypto, kid -> Optional.ofNullable(registre.get(kid)));

        UUID emissionId = UUID.randomUUID();
        Instant issuedAt = Instant.parse("2026-11-24T10:00:00Z");
        byte[] roi = digestOf("roi");
        byte[] mask = digestOf("mask");
        byte[] sd = Digests.sDigest(new byte[64]);
        byte[] fCommit = fCommitOf(emissionId, UUID.randomUUID());
        byte[] entete = WatermarkPayload.serializeUnsignedHeader(
                1, 100, emissionId, issuedAt, FlowType.CLINICAL, roi, mask, sd, fCommit);
        byte[] message = WatermarkPayload.buildSignedInput(entete);
        byte[] signatureKid2 = crypto.signBytes(2, message);
        assertTrue(crypto.verifyBytes(2, message, signatureKid2), "la signature est valide pour le kid 2");

        byte[] w = new WatermarkPayload(WatermarkPayload.VERSION_1, 1, 100, emissionId, issuedAt, FlowType.CLINICAL,
                roi, mask, sd, fCommit, signatureKid2).toBytes();
        VerificationResult r = service.verifyWatermark(w, roi, mask, sd);
        assertFalse(r.valid());
        assertEquals(VerificationReason.SIGNATURE_INVALIDE, r.reason());
        assertTrue(r.emission().isEmpty());
    }

    @Test
    void kidRevoqueEstRefuseMemeSiLaDateDeWEstAnterieure() {
        byte[] w = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        remplacerCle(Instant.parse("2027-01-01T00:00:00Z"), Instant.parse("2026-12-01T00:00:00Z"),
                PublicKeyStatusRegistry.KeyStatus.REVOKED);
        assertEquals(VerificationReason.CLE_EXPIREE_OU_REVOQUEE, verifier(watermarkService, w).reason());
    }

    @Test
    void kidRetireValidePourUneCopieAnterieureAuRetraitSeulement() {
        byte[] anterieure = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        byte[] posterieure = makeW(Instant.parse("2026-12-15T10:00:00Z"));
        remplacerCle(Instant.parse("2026-12-01T00:00:00Z"), null, PublicKeyStatusRegistry.KeyStatus.EXPIRED);
        assertTrue(verifier(watermarkService, anterieure).valid());
        assertEquals(VerificationReason.CLE_EXPIREE_OU_REVOQUEE, verifier(watermarkService, posterieure).reason());
    }
    @Test
    void emissionVerifieeExposeLesChampsDeW() {
        UUID emissionId = UUID.randomUUID();
        byte[] fCommit = fCommitOf(emissionId, UUID.randomUUID());
        byte[] w = watermarkService.generateWatermark(
                1, 100, emissionId, Instant.parse("2026-11-24T10:00:00Z"), FlowType.RESEARCH,
                digestOf("roi"), digestOf("mask"), Digests.sDigest(new byte[64]), fCommit);

        VerifiedEmission e = verifier(watermarkService, w).emission().orElseThrow();
        assertEquals(emissionId, e.emissionId());
        assertEquals(100, e.issuerId());
        assertEquals(1, e.kid());
        assertEquals(FlowType.RESEARCH, e.flow());
        assertArrayEquals(digestOf("roi"), e.roiDigest());
        assertArrayEquals(digestOf("mask"), e.maskDigest());
        assertArrayEquals(Digests.sDigest(new byte[64]), e.sDigest());
        assertArrayEquals(fCommit, e.fCommit());
        assertArrayEquals(ByteBuffer.allocate(16)
                .putLong(emissionId.getMostSignificantBits())
                .putLong(emissionId.getLeastSignificantBits()).array(), e.emissionIdBytes());

        // Échec fermé : une preuve refusée ne donne aucune émission.
        assertTrue(verifier(watermarkService, new byte[100]).emission().isEmpty());
    }
        /** Modifie un seul octet de W (XOR) et vérifie que la preuve est refusée avec le bon motif. */
    private void corrompreUnOctet(int offset, VerificationReason attendu) {
        byte[] w = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        assertEquals(WatermarkPayload.TOTAL_SIZE, w.length);
        w[offset] ^= 0x40;
        VerificationResult r = verifier(watermarkService, w);
        assertFalse(r.valid());
        assertEquals(attendu, r.reason());
        assertTrue(r.emission().isEmpty());
    }

    // Les 11 champs de W. Les condensats et fCommit sont couverts par la signature : la signature est
    // contrôlée avant les condensats, donc leur modification donne SIGNATURE_INVALIDE.

    @Test
    void champVersion() { corrompreUnOctet(0, VerificationReason.PREUVE_ABSENTE); }

    @Test
    void champKid() { corrompreUnOctet(2, VerificationReason.CLE_INCONNUE); }

    /** L'émetteur modifié ne possède pas le kid 1 : la paire (kid, émetteur) est inconnue du registre. */
    @Test
    void champIssuerId() { corrompreUnOctet(6, VerificationReason.CLE_INCONNUE); }

    @Test
    void champEmissionId() { corrompreUnOctet(7, VerificationReason.SIGNATURE_INVALIDE); }

    @Test
    void champIssuedAt() { corrompreUnOctet(30, VerificationReason.SIGNATURE_INVALIDE); }

    @Test
    void dateDeWHorsDeLIntervalleRefuseeSansException() {
        byte[] w = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        ByteBuffer.wrap(w).putLong(23, Long.MAX_VALUE);
        assertEquals(VerificationReason.PREUVE_ABSENTE, verifier(watermarkService, w).reason());
    }

    @Test
    void champFlow() { corrompreUnOctet(31, VerificationReason.PREUVE_ABSENTE); }

    @Test
    void champRoiDigest() { corrompreUnOctet(32, VerificationReason.SIGNATURE_INVALIDE); }

    @Test
    void champMaskDigest() { corrompreUnOctet(64, VerificationReason.SIGNATURE_INVALIDE); }

    @Test
    void champSDigest() { corrompreUnOctet(96, VerificationReason.SIGNATURE_INVALIDE); }

    @Test
    void champFCommit() { corrompreUnOctet(128, VerificationReason.SIGNATURE_INVALIDE); }

    @Tag("SEC-K06")
    @Test
    void champSignature() { corrompreUnOctet(144, VerificationReason.SIGNATURE_INVALIDE); }

    /** Cas où W est intact mais la copie a changé : les condensats recalculés diffèrent de ceux signés. */
    @Test
    void condensatsRecalculesDifferents() {
        byte[] w = makeW(Instant.parse("2026-11-24T10:00:00Z"));
        byte[] autreS = new byte[64];
        autreS[0] = 1;

        assertEquals(VerificationReason.MASQUE_MODIFIE, watermarkService.verifyWatermark(
                w, digestOf("roi"), digestOf("autre"), Digests.sDigest(new byte[64])).reason());
        assertEquals(VerificationReason.ROI_MODIFIEE, watermarkService.verifyWatermark(
                w, digestOf("autre"), digestOf("mask"), Digests.sDigest(new byte[64])).reason());
        assertEquals(VerificationReason.PARTITION_S_MODIFIEE, watermarkService.verifyWatermark(
                w, digestOf("roi"), digestOf("mask"), Digests.sDigest(autreS)).reason());
    }
}
