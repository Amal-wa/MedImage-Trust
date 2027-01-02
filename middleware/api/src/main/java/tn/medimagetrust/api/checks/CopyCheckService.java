package tn.medimagetrust.api.checks;

import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.ServiceUnavailableException;
import org.hibernate.StatelessSession;

import tn.medimagetrust.api.data.AnalysisAccusationRow;
import tn.medimagetrust.api.data.AnalysisResultRow;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.CheckRepository;
import tn.medimagetrust.api.data.CheckRepository_;
import tn.medimagetrust.api.data.DirectoryRepository;
import tn.medimagetrust.api.data.DirectoryRepository_;
import tn.medimagetrust.api.data.EmissionRepository;
import tn.medimagetrust.api.data.EmissionRepository_;
import tn.medimagetrust.api.data.EmissionRow;
import tn.medimagetrust.api.data.ImageRepository_;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.JobRepository_;
import tn.medimagetrust.api.data.PostgresKeyRegistry;
import tn.medimagetrust.api.data.ProcessingJobRow;
import tn.medimagetrust.api.data.VerificationResultRow;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;
import tn.medimagetrust.embedding.Digests;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.FBlockReader;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniDetector;
import tn.medimagetrust.embedding.RoniProfile;
import tn.medimagetrust.fingerprint.AttributionReport;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.fingerprint.ThresholdCalibrator;
import tn.medimagetrust.stego.StegoException;
import tn.medimagetrust.stego.StegoService;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyMetadata;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyStatus;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.VerifiedEmission;
import tn.medimagetrust.watermark.WatermarkService;

/**
 * Contrôle d'une copie envoyée par une personne : vérification (CU06), extraction du lien patient (CU05), analyse d'une
 * fuite (CU08). Le calcul se fait dans la place réservée à l'envoi ; le fichier envoyé n'est jamais gardé.
 *
 * <p><b>Registre.</b> La copie est cherchée par le condensat exact de son identifiant SOP. Les paramètres de lecture de W
 * (profondeur effective, mode signé) viennent du registre, jamais de la copie. Une preuve valide ne suffit pas : son
 * émission, sa clé et son empreinte doivent être celles du registre.</p>
 *
 * <p><b>Clé révoquée.</b> Tout est refusé, sauf une copie inscrite au registre avant la révocation avec cette même
 * empreinte de W : une clé volée peut antidater une preuve, pas le registre.</p>
 *
 * <p><b>Journal.</b> Chaque contrôle est inscrit avant l'enregistrement de son résultat et avant la réponse. Journal
 * indisponible : 503, rien n'est rendu.</p>
 */
@ApplicationScoped
public class CopyCheckService {

    /** Habilitation nominative de l'extraction du lien. */
    private static final String LINK_CAPABILITY = "extraction_lien";
    private static final String VERIFICATION = "verification";
    private static final String ANALYSIS = "analyse_fuite";
    /** Le calcul est fini quand le traitement est écrit ; la base exige seulement une date limite future. */
    private static final Duration JOB_TIME = Duration.ofMinutes(5);
    /** Rapport du score au seuil à partir duquel la confiance est moyenne, puis élevée. */
    static final double MEDIUM_CONFIDENCE = 1.25;
    static final double HIGH_CONFIDENCE = 2.0;

    /**
     * Verdict d'une vérification.
     *
     * @param reason motif de la liste fermée du contrat ; {@code null} : copie introuvable au registre, sans autre détail
     */
    public record Verification(UUID id, boolean conformant, String reason, byte[] sha256) {
    }

    /** Destinataire dont le score dépasse le seuil. */
    public record Accused(UUID recipientId, String label, double score, String confidence) {
    }

    /**
     * Rapport d'analyse, jamais une preuve.
     *
     * @param outcome   {@code attribue}, {@code incertain} ou {@code impossible}
     * @param threshold {@code null} si aucune comparaison n'a été possible
     */
    public record Analysis(UUID id, String outcome, Double threshold, List<Accused> accused, byte[] sha256) {
    }

    /** Ce qui reste de l'image d'origine pour l'analyse : sa RONI et ses copies marquées, aucun pixel. */
    public record Origin(UUID imageId, RoniProfile profile, List<EmissionRow> copies) {
    }

    /** Copie contrôlée ; {@code emission} et {@code pixels} présents seulement si elle est conforme. */
    private record Checked(String reason, EmissionRepository.Registered registered, VerifiedEmission emission,
                           PixelImage pixels) {
        static Checked refused(String reason, EmissionRepository.Registered registered) {
            return new Checked(reason, registered, null, null);
        }

        boolean valid() {
            return emission != null;
        }
    }

    private final DataSessions given;
    private final Supplier<Optional<AuditSink>> givenAudit;
    private final Clock clock;

    @Inject
    ApiPersistence persistence;
    @Inject
    Instance<AuditSink> auditSinks;
    @Inject
    KekStore keks;
    @Inject
    EncryptedFileStore files;

    /** Bean CDI. */
    public CopyCheckService() {
        this.given = null;
        this.givenAudit = null;
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests). */
    public CopyCheckService(DataSessions sessions, KekStore keks, EncryptedFileStore files, AuditSink audit, Clock clock) {
        this.given = Objects.requireNonNull(sessions, "sessions");
        this.keks = Objects.requireNonNull(keks, "magasin");
        this.files = Objects.requireNonNull(files, "fichiers");
        this.givenAudit = () -> Optional.ofNullable(audit);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    // ---------------------------------------------------------------------------------------------- vérification

    /** Vérifie une copie, quel que soit son établissement d'origine. */
    public Verification verify(MedImagePrincipal who, byte[] file, byte[] sha256, DicomAuditSink sink) {
        Checked checked;
        try {
            checked = check(who, read(file, sink));
        } catch (DicomRejectedException e) {
            checked = Checked.refused("format_invalide", null);
        }
        VerificationResultRow row = new VerificationResultRow();
        row.jobId = UUID.randomUUID();
        row.fileSha256 = sha256.clone();
        row.conformant = checked.valid();
        row.reason = checked.reason();
        record(who, VERIFICATION, AuditEventType.VERIFICATION, row.jobId, row.conformant ? "conformant" : "not_conformant",
                null, r -> {
                    r.insert(row);
                    return null;
                });
        return verification(row);
    }

    /** Verdict demandé par ce compte ; vide pour tout autre. */
    public Optional<Verification> verification(MedImagePrincipal who, UUID id) {
        return in(who, s -> job(s, who, id, VERIFICATION).flatMap(j -> new CheckRepository_(s).verification(id)))
                .map(CopyCheckService::verification);
    }

    private static Verification verification(VerificationResultRow row) {
        return new Verification(row.jobId, row.conformant, row.reason, row.fileSha256);
    }

    private Checked check(MedImagePrincipal who, DicomImage copy) {
        byte[] uid = StoredDicom.sha256(copy.sopInstanceUid().getBytes(StandardCharsets.US_ASCII));
        Optional<EmissionRepository.Registered> found = in(who, s -> new EmissionRepository_(s).registered(uid));
        if (found.isEmpty()) {
            return Checked.refused(null, null);
        }
        EmissionRepository.Registered r = found.get();
        if (r.degraded()) {
            return Checked.refused("preuve_absente", r); // copie émise sans marque
        }
        if (r.profileVersion() != EmbeddingProfile.PROFILE_VERSION) {
            return Checked.refused("profil_non_pris_en_charge", r);
        }
        PixelImage pixels;
        try {
            pixels = r.signedOutput() ? copy.signedCopyImage(r.bitsStored(), r.pixelRepresentation()) : copy.image();
        } catch (IllegalStateException e) {
            return Checked.refused("format_invalide", r); // le registre annonce une copie en mode signé
        }
        PublicKeyStatusRegistry keys = new PostgresKeyRegistry(sessions(), who.tid(), clock);
        VerificationResult result = new WatermarkService(crypto(who), kid -> keys.findByKid(kid)
                .map(k -> kid == r.signingKid() ? beforeRevocation(k, r.issuedAt()) : k))
                .verifyCopy(pixels, r.effectiveBits());
        if (!result.valid()) {
            return Checked.refused(switch (result.reason()) {
                case PREUVE_ABSENTE, CONFORME -> "preuve_absente";
                case CLE_INCONNUE -> "cle_inconnue";
                case CLE_EXPIREE_OU_REVOQUEE -> keys.findByKid(r.signingKid())
                        .filter(k -> k.status() == KeyStatus.REVOKED).isPresent() ? "cle_revoquee" : "cle_expiree";
                case SIGNATURE_INVALIDE -> "signature_invalide";
                case ROI_MODIFIEE -> "roi_modifiee";
                case MASQUE_MODIFIE -> "masque_modifie";
                case PARTITION_S_MODIFIEE -> "partition_s_modifiee";
            }, r);
        }
        VerifiedEmission emission = result.emission().orElseThrow();
        if (!emission.emissionId().equals(r.id()) || emission.kid() != r.signingKid()
                || !MessageDigest.isEqual(StoredDicom.sha256(result.payload().toBytes()), r.proofSha256())) {
            return Checked.refused("preuve_absente", r); // preuve d'une autre copie, ou jamais inscrite au registre
        }
        return new Checked("preuve_valide", r, emission, pixels);
    }

    /**
     * Clé révoquée après l'inscription de la copie au registre : lue comme retirée, pour cette copie seulement. L'empreinte
     * de W est ensuite comparée à celle du registre.
     */
    static KeyMetadata beforeRevocation(KeyMetadata key, Instant registeredAt) {
        if (key.status() != KeyStatus.REVOKED || key.revokedAt() == null || !registeredAt.isBefore(key.revokedAt())) {
            return key;
        }
        return new KeyMetadata(key.kid(), key.institutionId(), key.validFrom(), key.validTo(), null,
                key.validTo() == null ? KeyStatus.ACTIVE : KeyStatus.EXPIRED, key.publicKey());
    }

    // ---------------------------------------------------------------------------------------------- extraction du lien

    /** Vrai si ce compte est habilité ; un refus est inscrit au journal et compté par l'alerte A3. */
    public boolean mayExtract(MedImagePrincipal who) {
        if (in(who, s -> new DirectoryRepository_(s).capabilities(UUID.fromString(who.sub()), LINK_CAPABILITY)) == 1) {
            return true;
        }
        trace(who, AuditEventType.EXTRACTION, null, AuditOutcome.FAILURE, "not_entitled");
        return false;
    }

    /**
     * Référence de dossier portée par une copie de l'établissement ; vide, sans motif, dans tout autre cas : copie inconnue,
     * altérée, d'un autre établissement ou émise sans jeton. L'appelant a vérifié {@link #mayExtract}.
     *
     * @throws DicomRejectedException fichier refusé, inscrit au journal
     */
    public Optional<UUID> extract(MedImagePrincipal who, byte[] file, DicomAuditSink sink) throws DicomRejectedException {
        DicomImage copy;
        try {
            copy = read(file, sink);
        } catch (DicomRejectedException e) {
            trace(who, AuditEventType.EXTRACTION, null, AuditOutcome.FAILURE, "format");
            throw e;
        }
        Checked checked = check(who, copy);
        Optional<UUID> reference = checked.valid() ? open(who, checked) : Optional.empty();
        if (reference.isEmpty()) {
            trace(who, AuditEventType.EXTRACTION, null, AuditOutcome.FAILURE, "no_link");
        } else {
            trace(who, AuditEventType.EXTRACTION, checked.emission().emissionId(), AuditOutcome.SUCCESS, "extracted");
        }
        return reference;
    }

    private Optional<UUID> open(MedImagePrincipal who, Checked checked) {
        record Own(EmissionRow emission, ImageRow image) {
        }
        Optional<Own> own = in(who, s -> new EmissionRepository_(s).issued(checked.emission().emissionId())
                .filter(e -> e.tokenVersion != null && e.tokenVersion != 0)
                .flatMap(e -> new ImageRepository_(s).image(e.imageId).map(i -> new Own(e, i))));
        if (own.isEmpty()) {
            return Optional.empty();
        }
        EmissionRow e = own.get().emission();
        ProcessingQueue.checkpoint();
        byte[] mask = checked.emission().maskDigest();
        RoniProfile[] profile = new RoniProfile[1];
        if (!RoniDetector.anyCandidate(checked.pixels(), e.effectiveBits, p -> {
            profile[0] = p;
            return MessageDigest.isEqual(Digests.maskDigest(p), mask);
        })) {
            return Optional.empty();
        }
        try {
            byte[] reference = new StegoService(crypto(who)).extract(checked.pixels(), Partitions.of(profile[0]),
                    bytes(e.id), checked.emission().issuerId(), e.signingKid, e.tokenVersion).folderReference();
            // Le jeton dit la même chose que la base, ou rien n'est rendu.
            return MessageDigest.isEqual(reference, bytes(own.get().image().caseRef))
                    ? Optional.of(own.get().image().caseRef) : Optional.empty();
        } catch (StegoException x) {
            return Optional.empty();
        }
    }

    // ---------------------------------------------------------------------------------------------- analyse d'une fuite

    /**
     * Image d'origine désignée par la personne ; vide si elle n'existe pas dans cet établissement. L'original est lu ici,
     * avant l'envoi, puis relâché : une seule image reste en mémoire ensuite.
     */
    public Optional<Origin> origin(MedImagePrincipal who, UUID imageId) {
        record Found(ImageRow image, List<EmissionRow> copies) {
        }
        return in(who, s -> new ImageRepository_(s).image(imageId)
                .map(i -> new Found(i, new EmissionRepository_(s).markedCopies(imageId))))
                .map(f -> new Origin(imageId, f.copies().isEmpty() ? null : profile(who, f.image()), f.copies()));
    }

    private RoniProfile profile(MedImagePrincipal who, ImageRow row) {
        RoniProfile profile;
        try {
            profile = RoniDetector.detect(
                    StoredDicom.image(files, crypto(who), row.kekKid, row.fileId, row.sha256).image());
        } catch (StoredDicom.AlteredException e) {
            Audit.record(audit(), AuditEvent.of(who.tid(), AuditEventType.INTEGRITY_FAILURE, who.sub(),
                    row.id.toString(), AuditOutcome.FAILURE, "original", clock));
            throw e;
        }
        if (row.roniProfileVersion == null || profile.profileVersion() != row.roniProfileVersion
                || !MessageDigest.isEqual(Digests.maskDigest(profile), row.roniMaskSha256)) {
            throw new IllegalStateException("Masque RONI différent du masque enregistré");
        }
        return profile;
    }

    /**
     * Compare une copie suspecte aux destinataires de l'image d'origine. Personne n'est désigné sans franchissement du
     * seuil, ni si la preuve W désigne quelqu'un d'autre (RM09).
     *
     * @throws DicomRejectedException fichier refusé, inscrit au journal
     */
    public Analysis analyze(MedImagePrincipal who, Origin origin, byte[] file, byte[] sha256, DicomAuditSink sink)
            throws DicomRejectedException {
        DicomImage copy;
        try {
            copy = read(file, sink);
        } catch (DicomRejectedException e) {
            trace(who, AuditEventType.ANALYSIS, null, AuditOutcome.FAILURE, "format");
            throw e;
        }
        Scores scores = scores(who, origin, copy);
        AnalysisResultRow row = new AnalysisResultRow();
        row.jobId = UUID.randomUUID();
        row.fileSha256 = sha256.clone();
        row.outcome = scores.outcome();
        row.threshold = scores.threshold();
        List<AnalysisAccusationRow> accused = scores.accused().entrySet().stream().map(a -> {
            AnalysisAccusationRow r = new AnalysisAccusationRow();
            r.jobId = row.jobId;
            r.recipientId = a.getKey();
            r.score = a.getValue();
            r.confidence = confidence(a.getValue() / row.threshold);
            return r;
        }).sorted(Comparator.comparingDouble((AnalysisAccusationRow r) -> r.score).reversed()).toList();
        return record(who, ANALYSIS, AuditEventType.ANALYSIS, row.jobId, row.outcome, origin.imageId(), r -> {
            r.insert(row);
            accused.forEach(r::insert);
            return analysis(r.session(), row, accused);
        });
    }

    /** Rapport demandé par ce compte ; vide pour tout autre. */
    public Optional<Analysis> analysis(MedImagePrincipal who, UUID id) {
        return in(who, s -> job(s, who, id, ANALYSIS).flatMap(j -> new CheckRepository_(s).analysis(id))
                .map(row -> analysis(s, row, new CheckRepository_(s).accusations(id))));
    }

    private static Analysis analysis(StatelessSession s, AnalysisResultRow row, List<AnalysisAccusationRow> accused) {
        DirectoryRepository directory = new DirectoryRepository_(s);
        return new Analysis(row.jobId, row.outcome, row.threshold, accused.stream().map(a -> new Accused(a.recipientId,
                directory.recipient(a.recipientId).orElseThrow().label, a.score, a.confidence)).toList(), row.fileSha256);
    }

    static String confidence(double ratio) {
        return ratio >= HIGH_CONFIDENCE ? "elevee" : ratio >= MEDIUM_CONFIDENCE ? "moyenne" : "faible";
    }

    /** Résultat de la comparaison ; {@code accused} : destinataire → score, au-dessus de {@code threshold}. */
    private record Scores(String outcome, Double threshold, Map<UUID, Double> accused) {
        static final Scores IMPOSSIBLE = new Scores("impossible", null, Map.of());
    }

    /**
     * Le code d'un destinataire dépend du kid de l'émission : une comparaison par kid. Le seuil commun compte tous les
     * couples comparés, pour que plusieurs kid n'augmentent pas la probabilité d'accuser un innocent.
     */
    private Scores scores(MedImagePrincipal who, Origin origin, DicomImage copy) {
        Map<Integer, List<String>> byKid = new TreeMap<>();
        for (EmissionRow e : origin.copies()) {
            List<String> group = byKid.computeIfAbsent(e.signingKid, k -> new ArrayList<>());
            if (!group.contains(e.recipientId.toString())) {
                group.add(e.recipientId.toString());
            }
        }
        if (byKid.isEmpty()) {
            return Scores.IMPOSSIBLE;
        }
        // Mêmes paramètres pour toutes les copies d'une image : ils ne dépendent que de l'original.
        EmissionRow any = origin.copies().getFirst();
        PixelImage pixels;
        try {
            pixels = any.signedOutput ? copy.signedCopyImage(any.bitsStored, any.pixelRepresentation) : copy.image();
        } catch (IllegalStateException e) {
            return Scores.IMPOSSIBLE; // autre format de pixels que celui des copies émises
        }
        CryptoService crypto = crypto(who);
        Partitions partitions = Partitions.of(origin.profile());
        byte[] mask = Digests.maskDigest(origin.profile());
        int compared = byKid.values().stream().mapToInt(List::size).sum();
        List<AttributionReport> reports = new ArrayList<>();
        double threshold = 0;
        for (var group : byKid.entrySet()) {
            ProcessingQueue.checkpoint();
            AttributionReport report = FingerprintService.forKid(crypto, group.getKey()).analyze(bytes(origin.imageId()),
                    FBlockReader.of(pixels, partitions, any.effectiveBits), mask, group.getValue(), Optional.empty());
            if (report.verdict() != AttributionReport.Verdict.TOO_MANY_ERASURES) {
                reports.add(report);
                threshold = Math.max(threshold, ThresholdCalibrator.threshold(report.readableSymbols(), compared));
            }
        }
        if (reports.isEmpty()) {
            return Scores.IMPOSSIBLE;
        }
        Map<UUID, Double> accused = new HashMap<>();
        for (AttributionReport report : reports) {
            for (AttributionReport.Accusation a : report.accused()) {
                if (a.score() > threshold) {
                    accused.merge(UUID.fromString(a.recipientId()), a.score(), Math::max);
                }
            }
        }
        // W valide et destinataire absent des accusés : partition F d'une autre copie, personne n'est désigné.
        Optional<UUID> named = accused.isEmpty() ? Optional.empty() : named(who, origin, pixels, any.effectiveBits);
        if (accused.isEmpty() || named.isPresent() && !accused.containsKey(named.get())) {
            return new Scores("incertain", threshold, Map.of());
        }
        return new Scores("attribue", threshold, accused);
    }

    /** Destinataire de l'émission dont la preuve W est encore valide sur la copie. */
    private Optional<UUID> named(MedImagePrincipal who, Origin origin, PixelImage pixels, int effectiveBits) {
        return new WatermarkService(crypto(who), new PostgresKeyRegistry(sessions(), who.tid(), clock))
                .verifyCopy(pixels, effectiveBits).emission()
                .flatMap(v -> origin.copies().stream().filter(e -> e.id.equals(v.emissionId())).findFirst())
                .map(e -> e.recipientId);
    }

    // ---------------------------------------------------------------------------------------------- commun

    /** Fichier envoyé dont l'empreinte ne correspond pas à l'annonce : inscrit au journal, jamais lu. */
    public void refused(MedImagePrincipal who, AuditEventType type) {
        trace(who, type, null, AuditOutcome.FAILURE, "digest_mismatch");
    }

    /** Contrôle arrêté après {@link ProcessingQueue#TIME_LIMIT} : inscrit au journal, aucun résultat. */
    public void timedOut(MedImagePrincipal who, AuditEventType type) {
        trace(who, type, null, AuditOutcome.FAILURE, "timeout");
    }

    private static DicomImage read(byte[] file, DicomAuditSink sink) throws DicomRejectedException {
        DicomImage image = new DicomReader(sink).read(new ByteArrayInputStream(file), file.length);
        ProcessingQueue.checkpoint();
        return image;
    }

    /** Événement, puis traitement et résultat en une transaction ; enregistrement en échec : second événement. */
    private <T> T record(MedImagePrincipal who, String kind, AuditEventType type, UUID id, String reason, UUID target,
                         Function<CheckRepository, T> result) {
        trace(who, type, id, AuditOutcome.SUCCESS, reason);
        ProcessingJobRow job = new ProcessingJobRow();
        job.id = id;
        job.kind = kind;
        job.subject = UUID.fromString(who.sub());
        job.targetId = target;
        job.deadlineAt = clock.instant().plus(JOB_TIME);
        boolean recorded = false;
        try {
            T out = in(who, s -> {
                JobRepository_ jobs = new JobRepository_(s);
                jobs.insert(job);
                T value = result.apply(new CheckRepository_(s));
                if (jobs.complete(id, clock.instant()) != 1) {
                    throw new IllegalStateException("Traitement non clos");
                }
                return value;
            });
            recorded = true;
            return out;
        } finally {
            if (!recorded) {
                Audit.record(audit(), AuditEvent.of(who.tid(), type, who.sub(), id.toString(), AuditOutcome.FAILURE,
                        "not_recorded", clock));
            }
        }
    }

    private static Optional<ProcessingJobRow> job(StatelessSession s, MedImagePrincipal who, UUID id, String kind) {
        return new JobRepository_(s).job(id, UUID.fromString(who.sub())).filter(j -> kind.equals(j.kind));
    }

    private void trace(MedImagePrincipal who, AuditEventType type, UUID id, AuditOutcome outcome, String reason) {
        if (!Audit.record(audit(), AuditEvent.of(who.tid(), type, who.sub(), id == null ? null : id.toString(), outcome,
                reason, clock))) {
            throw new ServiceUnavailableException(ProcessingQueue.RETRY_AFTER_SECONDS);
        }
    }

    private CryptoService crypto(MedImagePrincipal who) {
        return new CryptoService(new TenantKeyProvider(sessions(), who.tid(), keks));
    }

    private static byte[] bytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }

    private <T> T in(MedImagePrincipal who, Function<StatelessSession, T> work) {
        return sessions().inTransaction(who.tid(), work::apply);
    }

    private DataSessions sessions() {
        return given != null ? given : persistence.sessions();
    }

    private Optional<AuditSink> audit() {
        if (givenAudit != null) {
            return givenAudit.get();
        }
        try {
            return auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
