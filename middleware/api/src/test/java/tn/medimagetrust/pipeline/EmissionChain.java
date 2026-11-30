package tn.medimagetrust.pipeline;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;
import tn.medimagetrust.dicom.DicomWriter;
import tn.medimagetrust.embedding.Digests;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.EmbeddingSession;
import tn.medimagetrust.embedding.FBlockReader;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniDetector;
import tn.medimagetrust.embedding.RoniProfile;
import tn.medimagetrust.fingerprint.AttributionReport;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.stego.StegoService;
import tn.medimagetrust.watermark.FlowType;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.VerifiedEmission;
import tn.medimagetrust.watermark.WatermarkService;

/**
 * Orchestration d'émission et de vérification, telle que la fera la couche REST, avec des registres <strong>en
 * mémoire, de test uniquement</strong> (registre d'émission, destinataires par image).
 *
 * <pre>
 * Émission     : dicom.read → EmbeddingSession.open (masque, B_eff) → fingerprint.prepare (code F, fCommit)
 *                → écriture de F → stego.embed (jeton S) → condensats → W signé → finish() → dicom.writeCopy
 * Vérification : dicom.read → watermark.verifyCopy (masque, W, clé du registre) → stego.extract (référence)
 *                → fingerprint.analyze (lecture de F, attribution)
 * </pre>
 *
 * <p>Le registre d'émission est indexé par le SOPInstanceUID de la copie (rendu par {@code writeCopy}) : c'est ce qui
 * donne B_eff au vérificateur avant toute lecture de W.</p>
 */
final class EmissionChain {

    static final int ISSUER = 100;
    static final Instant ISSUED_AT = Instant.parse("2026-11-24T10:00:00Z");
    /** Destinataires leurres ajoutés à chaque analyse : l'attribution doit choisir parmi plusieurs candidats. */
    private static final List<String> LEURRES = List.of("leurre-1", "leurre-2", "leurre-3", "leurre-4", "leurre-5");

    /** Ligne du registre d'émission (en mémoire). */
    record EmissionRecord(UUID emissionId, byte[] imageId, String recipientId, int effectiveBits,
                          boolean signedOutput, int bitsStored, int pixelRepresentation) {}

    /** Copie émise, avec ce que l'émetteur sait d'elle (pour fabriquer des copies modifiées dans les tests). */
    record Copy(byte[] file, String sopInstanceUid, UUID emissionId, String recipientId, byte[] reference,
                PixelImage image, RoniProfile profile, Partitions partitions) {}

    /** Résultat de la vérification complète : W, puis référence de S et attribution si W est accepté. */
    record Verification(VerificationResult watermark, Optional<byte[]> reference,
                        Optional<AttributionReport> attribution) {}

    private final CryptoService crypto;
    private final WatermarkService watermark;
    private final StegoService stego;
    private final int kid;
    private final Map<String, EmissionRecord> parCopie = new HashMap<>();
    private final Map<UUID, EmissionRecord> parEmission = new HashMap<>();
    private final Map<String, Set<String>> destinatairesParImage = new HashMap<>();

    EmissionChain(CryptoService crypto, WatermarkService watermark, int kid) {
        this.crypto = crypto;
        this.watermark = watermark;
        this.stego = new StegoService(crypto);
        this.kid = kid;
    }

    static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits())
                .array();
    }

    static DicomImage read(byte[] file) throws DicomRejectedException {
        return new DicomReader(DicomAuditSink.NONE).read(new ByteArrayInputStream(file), file.length);
    }

    /** Émission complète d'une copie de {@code originalFile} pour {@code recipientId}. */
    Copy emit(byte[] originalFile, byte[] imageId, String recipientId, byte[] reference)
            throws DicomRejectedException, IOException {
        DicomImage d = read(originalFile);
        if (!d.markability().markable()) {
            throw new IllegalArgumentException("fichier non marquable");
        }
        UUID emissionId = UUID.randomUUID();
        byte[] eid = uuidBytes(emissionId);

        EmbeddingSession session = EmbeddingSession.open(d.image());
        FingerprintService fingerprint = FingerprintService.forKid(crypto, kid);
        FingerprintService.EmissionFingerprint ef = fingerprint.prepare(imageId, eid, recipientId);
        byte[] maskDigest = session.maskDigest();
        fingerprint.embed(session.fChannel(), maskDigest, ef);
        stego.embed(session, reference, eid, ISSUER, kid);
        session.writeW(watermark.generateWatermark(kid, ISSUER, emissionId, ISSUED_AT, FlowType.CLINICAL,
                session.roiDigest(), maskDigest, session.sDigest(), ef.fCommit()));
        EmbeddingResult result = session.finish();

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String uid = new DicomWriter().writeCopy(d, result, out);

        EmissionRecord rec = new EmissionRecord(emissionId, imageId.clone(), recipientId, result.effectiveBits(),
                result.signedOutput(), d.bitsStored(), d.pixelRepresentation());
        parCopie.put(uid, rec);
        parEmission.put(emissionId, rec);
        destinatairesParImage.computeIfAbsent(HexFormat.of().formatHex(imageId), k -> new LinkedHashSet<>())
                .add(recipientId);
        return new Copy(out.toByteArray(), uid, emissionId, recipientId, reference.clone(), result.image(),
                session.profile(), session.partitions());
    }

    /** Vérification complète d'un fichier de copie. */
    Verification verify(byte[] copyFile) throws DicomRejectedException {
        DicomImage c = read(copyFile);
        EmissionRecord rec = parCopie.get(c.sopInstanceUid());
        if (rec == null) {
            throw new IllegalArgumentException("copie absente du registre d'émission");
        }
        PixelImage image = rec.signedOutput() ? c.signedCopyImage(rec.bitsStored(), rec.pixelRepresentation())
                : c.image();
        return verifyImage(image, rec.effectiveBits());
    }

    private Verification verifyImage(PixelImage image, int effectiveBits) {
        VerificationResult w = watermark.verifyCopy(image, effectiveBits);
        if (!w.valid()) {
            return new Verification(w, Optional.empty(), Optional.empty());
        }
        VerifiedEmission v = w.emission().orElseThrow();
        Partitions partitions = Partitions.of(masqueSigne(image, effectiveBits, v.maskDigest()));

        byte[] reference;
        try {
            reference = stego.extract(image, partitions, v.emissionIdBytes(), v.issuerId(), v.kid(),
                    StegoService.TOKEN_S_VERSION).folderReference();
        } catch (Exception e) {
            return new Verification(w, Optional.empty(), Optional.empty());
        }

        EmissionRecord em = parEmission.get(v.emissionId());
        List<String> candidats = new ArrayList<>(destinatairesParImage.get(HexFormat.of().formatHex(em.imageId())));
        candidats.addAll(LEURRES);
        AttributionReport report = FingerprintService.forKid(crypto, v.kid()).analyze(em.imageId(),
                FBlockReader.of(image, partitions, em.effectiveBits()), v.maskDigest(), candidats,
                Optional.of(em.recipientId()));
        return new Verification(w, Optional.of(reference), Optional.of(report));
    }

    /** Le masque candidat dont le condensat est celui signé dans W (celui que {@code verifyCopy} a retenu). */
    private static RoniProfile masqueSigne(PixelImage image, int effectiveBits, byte[] maskDigest) {
        for (RoniProfile p : RoniDetector.candidates(image, effectiveBits)) {
            if (MessageDigest.isEqual(Digests.maskDigest(p), maskDigest)) {
                return p;
            }
        }
        throw new IllegalStateException("masque signé introuvable");
    }

    /**
     * Fichier de copie dont les pixels sont ceux de {@code modified} : seuls les octets des pixels qui diffèrent de
     * {@code copy.image()} changent dans le fichier (PixelData en dernier, 16 bits petit-boutiste, non signé).
     */
    static byte[] patchFile(Copy copy, PixelImage modified) {
        byte[] file = copy.file().clone();
        PixelImage before = copy.image();
        int n = before.pixelCount();
        int base = file.length - 2 * n;
        for (int i = 0; i < n; i++) {
            int v = modified.pixel(i);
            if (v != before.pixel(i)) {
                file[base + 2 * i] = (byte) v;
                file[base + 2 * i + 1] = (byte) (v >>> 8);
            }
        }
        return file;
    }
}
