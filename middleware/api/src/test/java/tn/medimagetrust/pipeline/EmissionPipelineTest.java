package tn.medimagetrust.pipeline;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.UUID;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.fingerprint.AttributionReport;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;
import tn.medimagetrust.embedding.LsbChannel;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.stego.StegoService;
import tn.medimagetrust.watermark.FlowType;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;
import tn.medimagetrust.watermark.VerificationReason;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.VerifiedEmission;
import tn.medimagetrust.watermark.WatermarkService;

/**
 * Chaîne complète sur fantôme, vue de l'appelant (comme la future couche d'orchestration) : fingerprint donne le
 * fCommit, crypto scelle le jeton S, embedding marque et fournit les condensats, watermark signe W ; puis la copie est
 * vérifiée ({@code verifyCopy}) et le jeton S est rouvert avec l'émission vérifiée.
 *
 * <p>Ce test est dans son propre package : il relie fingerprint, stego et watermark, ce que la règle R5 interdit au
 * code de production de watermark.</p>
 */
class EmissionPipelineTest {

    private static final int KID = 1;
    private static final int ISSUER = 100;
    private static final Instant ISSUED_AT = Instant.parse("2026-11-24T10:00:00Z");

    private CryptoService cryptoService;
    private Map<Integer, PublicKeyStatusRegistry.KeyMetadata> registryMap;
    private WatermarkService watermarkService;

    @BeforeEach
    void setUp() {
        InMemoryKeyProvider keyProvider = new InMemoryKeyProvider();
        keyProvider.registerNewKek(KID);
        cryptoService = new CryptoService(keyProvider);
        registryMap = new HashMap<>();
        registryMap.put(KID, cle(PublicKeyStatusRegistry.KeyStatus.ACTIVE, null));
        watermarkService = new WatermarkService(cryptoService, kid -> Optional.ofNullable(registryMap.get(kid)));
    }

    private PublicKeyStatusRegistry.KeyMetadata cle(PublicKeyStatusRegistry.KeyStatus statut, Instant revokedAt) {
        return new PublicKeyStatusRegistry.KeyMetadata(KID, ISSUER, Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"), revokedAt, statut, cryptoService.publicKey(KID));
    }

    private static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16)
                .putLong(id.getMostSignificantBits())
                .putLong(id.getLeastSignificantBits())
                .array();
    }

    private byte[] fCommitOf(UUID emissionId, UUID recipientId) {
        FingerprintService fp = FingerprintService.forKid(cryptoService, KID);
        byte[] imageId = uuidBytes(UUID.fromString("00000000-0000-0000-0000-000000000001"));
        return fp.prepare(imageId, uuidBytes(emissionId), recipientId.toString()).fCommit();
    }

    private record Emission(UUID emissionId, byte[] fCommit, byte[] reference, PipelineSupport.Marked marked) {
        PixelImage copie() { return marked.marked(); }
        int beff() { return marked.effectiveBits(); }
    }

    /** Émission complète : S est un vrai jeton scellé, les condensats viennent de la session, W est signé (kid 1). */
    private Emission emettre() {
        UUID emissionId = UUID.randomUUID();
        byte[] fCommit = fCommitOf(emissionId, UUID.randomUUID());
        byte[] reference = new byte[StegoService.FOLDER_REFERENCE_BYTES];
        new Random(7).nextBytes(reference);
        byte[] s = cryptoService.sealTokenS(KID, StegoService.TOKEN_S_VERSION, uuidBytes(emissionId), ISSUER,
                reference);
        PipelineSupport.Marked marked = PipelineSupport.mark(PipelineSupport.normalImage(), s, 1L,
                (roi, mask, sd) -> watermarkService.generateWatermark(
                        KID, ISSUER, emissionId, ISSUED_AT, FlowType.RESEARCH, roi, mask, sd, fCommit));
        return new Emission(emissionId, fCommit, reference, marked);
    }

    private VerificationResult verifier(PixelImage copie, int beff) {
        return watermarkService.verifyCopy(copie, beff);
    }

    private static void refus(VerificationResult r, VerificationReason attendu) {
        assertFalse(r.valid());
        assertEquals(attendu, r.reason());
        assertTrue(r.emission().isEmpty(), "échec fermé : aucune émission exposée");
    }

    // ---- Acceptation ----

    @Test
    void copieMarqueeEstAcceptee() {
        Emission e = emettre();
        VerificationResult r = verifier(e.copie(), e.beff());
        assertTrue(r.valid());
        assertEquals(VerificationReason.CONFORME, r.reason());
        VerifiedEmission v = r.emission().orElseThrow();
        assertEquals(e.emissionId(), v.emissionId());
        assertEquals(ISSUER, v.issuerId());
        assertEquals(KID, v.kid());
        assertEquals(FlowType.RESEARCH, v.flow());
        assertArrayEquals(e.fCommit(), v.fCommit());
    }

    /** L'émission vérifiée suffit à rouvrir le jeton S (kid, émetteur et identifiant lus dans W). */
    @Test
    void emissionVerifieeOuvreLeJetonS() throws Exception {
        Emission e = emettre();
        VerifiedEmission v = verifier(e.copie(), e.beff()).emission().orElseThrow();
        StegoService.Token token = new StegoService(cryptoService).extract(e.copie(), e.marked().partitions(),
                v.emissionIdBytes(), v.issuerId(), v.kid(), StegoService.TOKEN_S_VERSION);
        assertArrayEquals(e.reference(), token.folderReference());
    }

    /** Le fCommit lu dans W est celui que fingerprint recalcule pour le bon destinataire, et seulement lui. */
    @Test
    void fCommitDeLaCopieEstCeluiDeFingerprint() {
        Emission e = emettre();
        VerifiedEmission v = verifier(e.copie(), e.beff()).emission().orElseThrow();
        assertArrayEquals(e.fCommit(), v.fCommit());
        assertFalse(Arrays.equals(v.fCommit(), fCommitOf(e.emissionId(), UUID.randomUUID())));
    }

    // ---- Copie modifiée ----

    @Test
    void imageNonMarqueeEstRefusee() {
        Emission e = emettre();
        VerificationResult r = verifier(e.marked().original(), e.beff());
        assertFalse(r.valid());
        assertTrue(r.emission().isEmpty());
    }

    @Test
    void pixelDeRoiModifieDonneRoiModifiee() {
        Emission e = emettre();
        refus(verifier(PipelineSupport.withRoiPixelChanged(e.marked()), e.beff()), VerificationReason.ROI_MODIFIEE);
    }

    @Test
    void partitionSRemplaceeDonnePartitionSModifiee() {
        Emission e = emettre();
        byte[] autreS = new byte[64];
        new Random(99).nextBytes(autreS);
        refus(verifier(PipelineSupport.withS(e.marked(), autreS), e.beff()), VerificationReason.PARTITION_S_MODIFIEE);
    }

    @Test
    void signatureDeWAltereeDonneSignatureInvalide() {
        Emission e = emettre();
        PixelImage copie = e.copie();
        byte[] w = LsbChannel.reader(copie, e.marked().partitions()).readW();
        w[150] ^= 0x01;
        refus(verifier(PipelineSupport.withW(e.marked(), w), e.beff()), VerificationReason.SIGNATURE_INVALIDE);
    }

    @Test
    void copieNulleEstRefusee() {
        refus(verifier(null, 12), VerificationReason.PREUVE_ABSENTE);
    }

    // ---- Registre ----

    @Test
    void cleRetireeDuRegistreRefuseLaCopie() {
        Emission e = emettre();
        registryMap.remove(KID);
        refus(verifier(e.copie(), e.beff()), VerificationReason.CLE_INCONNUE);
    }

    @Test
    void cleRevoqueeRefuseLaCopie() {
        Emission e = emettre();
        registryMap.put(KID, cle(PublicKeyStatusRegistry.KeyStatus.REVOKED, Instant.parse("2026-12-01T00:00:00Z")));
        refus(verifier(e.copie(), e.beff()), VerificationReason.CLE_EXPIREE_OU_REVOQUEE);
    }

    /** B_eff hors plage : le détecteur refuse, la copie est rejetée (échec fermé). */
    @Test
    void effectiveBitsHorsPlageEstRefuse() {
        Emission e = emettre();
        for (int faux : new int[] {0, 1, 7, 17, 99}) {
            refus(verifier(e.copie(), faux), VerificationReason.PREUVE_ABSENTE);
        }
    }

    /** Un B_eff valide mais différent ne peut jamais faire accepter une autre identité que celle signée. */
    @Test
    void effectiveBitsDifferentNeDonneJamaisUneAutreIdentite() {
        Emission e = emettre();
        for (int b = 8; b <= 16; b++) {
            VerificationResult r = verifier(e.copie(), b);
            if (r.valid()) {
                assertEquals(e.emissionId(), r.emission().orElseThrow().emissionId());
                assertArrayEquals(e.fCommit(), r.emission().orElseThrow().fCommit());
            } else {
                assertTrue(r.emission().isEmpty());
            }
        }
    }

    // ==== Point 8 : chaîne complète avec dicom, stego et fingerprint (registres en mémoire, EmissionChain) ====

    private static final byte[] IMAGE_ID = uuidBytes(UUID.fromString("00000000-0000-0000-0000-0000000000a1"));

    private EmissionChain chaine() {
        return new EmissionChain(cryptoService, watermarkService, KID);
    }

    private static byte[] reference(long graine) {
        byte[] r = new byte[StegoService.FOLDER_REFERENCE_BYTES];
        new Random(graine).nextBytes(r);
        return r;
    }

    /** Fichier DICOM d'un fantôme 12 bits (512 × 512, fond sombre, ellipse claire). */
    private static byte[] fantome12Bits(long graine) {
        PixelImage img = Phantoms.build(Phantoms.normalSpec(), graine).image();
        assertEquals(12, img.bitsStored());
        return DicomPipelineSupport.fichier(img);
    }

    private static Set<String> accuses(AttributionReport report) {
        return report.accused().stream().map(AttributionReport.Accusation::recipientId).collect(Collectors.toSet());
    }

    /** Vérification acceptée, bonne référence de dossier, bon destinataire attribué (et lui seul). */
    private static void verificationComplete(EmissionChain.Copy copie, EmissionChain.Verification v) {
        assertTrue(v.watermark().valid(), () -> "W refusé : " + v.watermark().reason());
        assertEquals(VerificationReason.CONFORME, v.watermark().reason());
        assertEquals(copie.emissionId(), v.watermark().emission().orElseThrow().emissionId());
        assertArrayEquals(copie.reference(), v.reference().orElseThrow(), "référence de dossier");
        AttributionReport report = v.attribution().orElseThrow();
        assertEquals(AttributionReport.Verdict.ACCUSED, report.verdict());
        assertEquals(Set.of(copie.recipientId()), accuses(report), "destinataire attribué");
    }

    private static void refusComplet(EmissionChain.Verification v, VerificationReason attendu) {
        refus(v.watermark(), attendu);
        assertTrue(v.reference().isEmpty(), "aucune référence après un refus");
        assertTrue(v.attribution().isEmpty(), "aucune attribution après un refus");
    }

    @Test
    void fantome12BitsChaineCompleteOk() throws Exception {
        EmissionChain chaine = chaine();
        EmissionChain.Copy copie = chaine.emit(fantome12Bits(11L), IMAGE_ID, "destinataire-a", reference(1));
        verificationComplete(copie, chaine.verify(copie.file()));
    }

    /** Une copie émise par la version précédente : même preuve, même référence de dossier, même destinataire. */
    @Test
    void copieAuFormatPrecedentToujoursVerifiee() throws Exception {
        EmissionChain chaine = chaine();
        byte[] original = fantome12Bits(12L);
        EmissionChain.Copy copie = chaine.emit(original, IMAGE_ID, "destinataire-a", reference(1));
        byte[] precedente = DicomPipelineSupport.formatPrecedent(copie.file(), original);
        assertFalse(java.util.Arrays.equals(copie.file(), precedente));
        verificationComplete(copie, chaine.verify(precedente));
        verificationComplete(copie, chaine.verify(copie.file()));
    }

    @Test
    void octetModifieDansLaRoiDonneRoiModifiee() throws Exception {
        EmissionChain chaine = chaine();
        EmissionChain.Copy copie = chaine.emit(fantome12Bits(11L), IMAGE_ID, "destinataire-a", reference(1));
        PixelImage modifiee = PipelineSupport.withRoiPixelChanged(copie.image(), copie.profile());
        refusComplet(chaine.verify(EmissionChain.patchFile(copie, modifiee)), VerificationReason.ROI_MODIFIEE);
    }

    /** Un octet de W modifié (identifiant d'émission, condensat, fCommit ou signature) : la signature ne tient plus. */
    @ParameterizedTest
    @ValueSource(ints = {7, 40, 130, 180})
    void octetModifieDansWDonneSignatureInvalide(int offset) throws Exception {
        EmissionChain chaine = chaine();
        EmissionChain.Copy copie = chaine.emit(fantome12Bits(11L), IMAGE_ID, "destinataire-a", reference(1));
        byte[] w = LsbChannel.reader(copie.image(), copie.partitions()).readW();
        w[offset] ^= 0x10;
        PixelImage modifiee = PipelineSupport.withW(copie.image(), copie.partitions(), w);
        refusComplet(chaine.verify(EmissionChain.patchFile(copie, modifiee)), VerificationReason.SIGNATURE_INVALIDE);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 63})
    void octetModifieDansSDonnePartitionSModifiee(int offset) throws Exception {
        EmissionChain chaine = chaine();
        EmissionChain.Copy copie = chaine.emit(fantome12Bits(11L), IMAGE_ID, "destinataire-a", reference(1));
        byte[] s = LsbChannel.reader(copie.image(), copie.partitions()).readS();
        s[offset] ^= 0x01;
        PixelImage modifiee = PipelineSupport.withS(copie.image(), copie.partitions(), s);
        refusComplet(chaine.verify(EmissionChain.patchFile(copie, modifiee)),
                VerificationReason.PARTITION_S_MODIFIEE);
    }

    /** Le W valide d'une copie, collé dans la copie d'une autre image, ne vaut pas pour elle. */
    @Test
    void copieTransplanteeEstRefusee() throws Exception {
        EmissionChain chaine = chaine();
        EmissionChain.Copy source = chaine.emit(fantome12Bits(11L), IMAGE_ID, "destinataire-a", reference(1));
        byte[] autreImage = uuidBytes(UUID.fromString("00000000-0000-0000-0000-0000000000b2"));
        EmissionChain.Copy cible = chaine.emit(fantome12Bits(22L), autreImage, "destinataire-b", reference(2));

        byte[] wSource = LsbChannel.reader(source.image(), source.partitions()).readW();
        PixelImage greffee = PipelineSupport.withW(cible.image(), cible.partitions(), wSource);
        EmissionChain.Verification v = chaine.verify(EmissionChain.patchFile(cible, greffee));

        assertFalse(v.watermark().valid());
        assertTrue(Set.of(VerificationReason.MASQUE_MODIFIE, VerificationReason.ROI_MODIFIEE,
                VerificationReason.PARTITION_S_MODIFIEE).contains(v.watermark().reason()),
                () -> "motif inattendu : " + v.watermark().reason());
        assertTrue(v.reference().isEmpty());
        assertTrue(v.attribution().isEmpty());
        // La copie d'origine reste valide.
        verificationComplete(source, chaine.verify(source.file()));
    }

    /** Deux destinataires de la même image : chaque copie est attribuée à son destinataire, jamais à l'autre. */
    @Tag("BF07")
    @Test
    void deuxDestinatairesDeLaMemeImageSansConfusion() throws Exception {
        EmissionChain chaine = chaine();
        byte[] original = fantome12Bits(11L);
        EmissionChain.Copy a = chaine.emit(original, IMAGE_ID, "destinataire-a", reference(1));
        EmissionChain.Copy b = chaine.emit(original, IMAGE_ID, "destinataire-b", reference(2));
        assertNotEquals(a.sopInstanceUid(), b.sopInstanceUid());

        EmissionChain.Verification va = chaine.verify(a.file());
        EmissionChain.Verification vb = chaine.verify(b.file());
        verificationComplete(a, va);
        verificationComplete(b, vb);
        assertFalse(accuses(va.attribution().orElseThrow()).contains("destinataire-b"));
        assertFalse(accuses(vb.attribution().orElseThrow()).contains("destinataire-a"));
        assertNotEquals(va.watermark().emission().orElseThrow().emissionId(),
                vb.watermark().emission().orElseThrow().emissionId());
    }

    /**
     * Fichiers marquables du corpus réel (docs/CORPUS.md) : CT GE (12 bits) et IRM Siemens (B_eff = 8). Exclu par
     * défaut (tag corpus, {@code -Dgroups=corpus}) et ignoré sans {@code MEDIMAGE_CORPUS_DIR}.
     */
    @Tag("corpus")
    @ParameterizedTest
    @ValueSource(strings = {"ct-01-ge.dcm", "mr-02-siemens.dcm"})
    void corpusCtEtIrmChaineCompleteOk(String nom) throws Exception {
        String dir = System.getenv("MEDIMAGE_CORPUS_DIR");
        Assumptions.assumeTrue(dir != null && !dir.isBlank(), "MEDIMAGE_CORPUS_DIR absent : corpus ignoré");
        Path fichier = Path.of(dir).resolve(nom);
        assertTrue(Files.isRegularFile(fichier), "fichier absent du corpus : lancer scripts/corpus/fetch-corpus.sh");
        byte[] original = Files.readAllBytes(fichier);

        EmissionChain chaine = chaine();
        EmissionChain.Copy a = chaine.emit(original, IMAGE_ID, "destinataire-a", reference(1));
        EmissionChain.Copy b = chaine.emit(original, IMAGE_ID, "destinataire-b", reference(2));
        verificationComplete(a, chaine.verify(a.file()));
        verificationComplete(b, chaine.verify(b.file()));
    }
}
