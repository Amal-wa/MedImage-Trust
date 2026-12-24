package tn.medimagetrust.api.images;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.event.Startup;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.ServiceUnavailableException;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.DirectoryRepository_;
import tn.medimagetrust.api.data.ImageRepository_;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.data.RoniDecisionRow;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;
import tn.medimagetrust.dicom.Markability;
import tn.medimagetrust.embedding.Digests;
import tn.medimagetrust.embedding.EmbeddingException;
import tn.medimagetrust.embedding.RoniDetector;
import tn.medimagetrust.embedding.RoniProfile;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Images d'un établissement (CU02, CU16) : import, liste, aperçu, masque RONI, décision.
 *
 * <p>Toute lecture passe par le tenant du jeton (Hibernate et RLS) : l'image d'un autre établissement est introuvable,
 * comme une image inexistante.</p>
 *
 * <p><b>Rien sans trace.</b> L'événement d'audit est écrit avant l'enregistrement ; journal indisponible : opération
 * refusée. Si l'enregistrement échoue ensuite, un second événement d'échec le dit. Un fichier chiffré est écrit avant sa
 * ligne en base, et supprimé si elle n'est pas enregistrée.</p>
 *
 * <p>L'analyse de la RONI est faite pendant l'import, sur l'image déjà lue : l'original n'est pas déchiffré une seconde
 * fois et aucune image ne reste en attente d'analyse après un arrêt du serveur.</p>
 */
@ApplicationScoped
public class ImageService {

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
    @Inject
    ProcessingQueue queue;

    /** Bean CDI. */
    public ImageService() {
        this.given = null;
        this.givenAudit = null;
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests). */
    public ImageService(DataSessions sessions, KekStore keks, EncryptedFileStore files, ProcessingQueue queue,
                        AuditSink audit, Clock clock) {
        this.given = Objects.requireNonNull(sessions, "sessions");
        this.keks = Objects.requireNonNull(keks, "magasin");
        this.files = Objects.requireNonNull(files, "fichiers");
        this.queue = Objects.requireNonNull(queue, "file");
        this.givenAudit = () -> Optional.ofNullable(audit);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Au démarrage : supprime les restes d'écritures interrompues. Un échec est signalé, l'import reste fermé seul. */
    void onStart(@Observes Startup event) {
        try {
            int removed = files.cleanTemporaries(clock.instant());
            if (removed > 0) {
                SafeLog.info("Fichiers temporaires supprimés : {0}", removed);
            }
        } catch (RuntimeException e) {
            SafeLog.warn("Nettoyage du répertoire de données impossible ({0})", e.getClass().getSimpleName());
        }
    }

    /** Page des images de l'établissement, les plus récentes d'abord, après {@code from}. */
    public Page<ImageRow> list(MedImagePrincipal who, Page.Position from, int size) {
        return sessions().inTransaction(who.tid(), s -> new ImageRepository_(s).page(from, size));
    }

    /**
     * Vérifie que l'établissement peut chiffrer un original, avant d'en lire un seul octet.
     *
     * @throws ServiceNotConfiguredException aucune KEK active, ou KEK absente du magasin
     */
    public void requireConfigured(MedImagePrincipal who) {
        TenantKeyProvider keys = keys(who);
        keys.kek(keys.activeKid());
    }

    /**
     * Vrai si ce compte ne peut pas valider la RONI proposée : il a importé l'image, et l'établissement exige une autre
     * personne. Il peut toujours la refuser.
     */
    public boolean otherPersonRequired(MedImagePrincipal who, ImageRow row) {
        return "roni_proposee".equals(row.state) && row.importedBy.toString().equals(who.sub())
                && sessions().inTransaction(who.tid(), s -> new DirectoryRepository_(s).policy(who.tid()))
                .map(p -> p.secondPersonRequired).orElse(false);
    }

    /** Image de l'établissement ; vide si elle n'existe pas ou appartient à un autre. */
    public Optional<ImageRow> find(MedImagePrincipal who, UUID id) {
        return sessions().inTransaction(who.tid(), s -> new ImageRepository_(s).image(id));
    }

    /**
     * Contrôle, analyse, chiffre et enregistre un fichier DICOM.
     *
     * @param file   octets reçus
     * @param sha256 empreinte de ces octets, calculée par le serveur
     * @param sink   destinataire des événements de la lecture DICOM
     * @throws DicomRejectedException fichier refusé, déjà inscrit au journal
     */
    public ImageRow importImage(MedImagePrincipal who, byte[] file, byte[] sha256, DicomAuditSink sink)
            throws DicomRejectedException {
        ImageRow row = new ImageRow();
        Proposal proposal;
        try {
            DicomImage dicom = new DicomReader(sink).read(new ByteArrayInputStream(file), file.length);
            row.modality = dicom.modality();
            row.pixelRows = dicom.rows();
            row.pixelCols = dicom.cols();
            row.bitsStored = (short) dicom.bitsStored();
            row.pixelRepresentation = (short) dicom.pixelRepresentation();
            proposal = propose(dicom);
        } catch (DicomRejectedException e) {
            // Préambule d'exécutable : déjà inscrit par la lecture ; un second événement compterait double (alerte A2).
            if (e.reason() != DicomRejectedException.Reason.SUSPICIOUS_PREAMBLE) {
                refused(who, e.reason().name().toLowerCase(Locale.ROOT));
            }
            throw e;
        }
        row.id = UUID.randomUUID();
        row.caseRef = UUID.randomUUID();
        row.sha256 = sha256.clone();
        row.sizeBytes = file.length;
        row.importedBy = UUID.fromString(who.sub());
        row.state = proposal.reason() == null ? "analyse_en_cours" : "non_marquable";
        row.notMarkableReason = proposal.reason();

        CryptoService crypto = crypto(who);
        row.kekKid = crypto.activeKid();
        row.fileId = files.store(crypto, row.kekKid, file);
        boolean recorded = false;
        boolean traced = false;
        try {
            trace(who, AuditEventType.IMPORT, row.id, "imported");
            traced = true;
            ImageRow saved = sessions().inTransaction(who.tid(), s -> {
                ImageRepository_ images = new ImageRepository_(s);
                images.insert(row);
                if (proposal.profile() != null) {
                    RoniProfile p = proposal.profile();
                    if (images.proposeMask(row.id, Digests.maskDigest(p), p.roniBlockCount(),
                            (short) p.profileVersion()) != 1) {
                        throw new IllegalStateException("Proposition de RONI non enregistrée");
                    }
                }
                return images.image(row.id).orElseThrow();
            });
            recorded = true;
            return saved;
        } finally {
            if (!recorded) {
                files.delete(row.fileId);
                if (traced) {
                    failure(who, AuditEventType.IMPORT, row.id);
                }
            }
        }
    }

    /** Inscrit au journal un fichier refusé avant sa lecture (empreinte différente) ou par elle. */
    public void refused(MedImagePrincipal who, String reason) {
        if (!Audit.record(audit(), AuditEvent.of(who.tid(), AuditEventType.IMPORT, who.sub(), null,
                AuditOutcome.FAILURE, reason, clock))) {
            throw new ServiceUnavailableException(ProcessingQueue.RETRY_AFTER_SECONDS);
        }
    }

    /**
     * Aperçu PNG ; vide si l'image est introuvable.
     *
     * @throws ImageConflictException annotation incrustée déclarée : ses pixels peuvent porter un nom, jamais affichés
     */
    public Optional<byte[]> preview(MedImagePrincipal who, UUID id) {
        return find(who, id).map(row -> {
            if ("annotation_incrustee".equals(row.notMarkableReason)) {
                throw new ImageConflictException();
            }
            return queue.render(() -> PreviewRenderer.preview(original(who, row).image()));
        });
    }

    /** Masque PNG de la RONI proposée ; vide si l'image est introuvable ou n'a pas de proposition. */
    public Optional<byte[]> mask(MedImagePrincipal who, UUID id) {
        return find(who, id).filter(row -> row.roniMaskSha256 != null).map(row -> queue.render(() -> {
            RoniProfile profile = RoniDetector.detect(original(who, row).image());
            // Une personne ne valide que le masque enregistré : tout écart arrête l'affichage.
            if (profile.profileVersion() != row.roniProfileVersion
                    || !MessageDigest.isEqual(Digests.maskDigest(profile), row.roniMaskSha256)) {
                throw new IllegalStateException("Masque RONI différent du masque enregistré");
            }
            return PreviewRenderer.mask(profile);
        }));
    }

    /**
     * Enregistre la décision et le nouvel état ; vide si l'image est introuvable.
     *
     * @throws ImageConflictException aucune proposition en attente, ou décision déjà prise
     * @throws SecondPersonException  validation par la personne qui a importé, refusée par la politique ; la base la refuse
     *                                aussi ({@code roni_decision_check_insert})
     */
    public Optional<ImageRow> decide(MedImagePrincipal who, UUID id, RoniDecision decision) {
        Optional<ImageRow> found = find(who, id);
        if (found.isEmpty()) {
            return found;
        }
        ImageRow row = found.get();
        if (!"roni_proposee".equals(row.state)) {
            throw new ImageConflictException();
        }
        AuditEventType type = decision.accepted() ? AuditEventType.RONI_VALIDATED : AuditEventType.RONI_REFUSED;
        if (decision.accepted() && otherPersonRequired(who, row)) {
            failure(who, type, id);
            throw new SecondPersonException();
        }
        trace(who, type, id, decision.accepted() ? "validated" : decision.refusal().code());
        RoniDecisionRow d = new RoniDecisionRow();
        d.id = UUID.randomUUID();
        d.imageId = id;
        d.maskSha256 = row.roniMaskSha256;
        d.profileVersion = row.roniProfileVersion;
        d.decision = decision.accepted() ? "valider" : "refuser";
        d.reason = decision.accepted() ? null : decision.refusal().code();
        d.noBurnedText = decision.accepted();
        d.decidedBy = UUID.fromString(who.sub());
        boolean recorded = false;
        try {
            Optional<ImageRow> updated = sessions().inTransaction(who.tid(), s -> {
                ImageRepository_ images = new ImageRepository_(s);
                images.insert(d);
                int changed = decision.accepted() ? images.markable(id) : images.notMarkable(id, "roni_refusee");
                if (changed != 1) {
                    throw new ImageConflictException();
                }
                return images.image(id);
            });
            recorded = true;
            return updated;
        } catch (RuntimeException e) {
            // Deux décisions en même temps : la base n'en garde qu'une.
            if (uniqueViolation(e)) {
                throw new ImageConflictException();
            }
            throw e;
        } finally {
            if (!recorded) {
                failure(who, type, id);
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- analyse

    /** Masque proposé, ou motif « non marquable ». */
    private record Proposal(RoniProfile profile, String reason) {
    }

    private static Proposal propose(DicomImage dicom) {
        Markability markability = dicom.markability();
        if (markability != Markability.MARKABLE) {
            return new Proposal(null, markability == Markability.BURNED_IN_ANNOTATION
                    ? "annotation_incrustee" : "overlay_present");
        }
        try {
            return new Proposal(RoniDetector.detect(dicom.image()), null);
        } catch (EmbeddingException e) {
            return new Proposal(null, switch (e.reason()) {
                case TOO_FEW_RONI_BLOCKS, GUARD_VIOLATION -> "capacite_insuffisante";
                case ROI_TOO_SMALL -> "roi_insuffisante";
                case BURNED_IN_ANNOTATION -> "annotation_incrustee";
                case OVERLAY_PRESENT -> "overlay_present";
                default -> throw e;
            });
        }
    }

    /** Original déchiffré et relu, après contrôle de son empreinte ; un écart est inscrit au journal (alerte A6). */
    private DicomImage original(MedImagePrincipal who, ImageRow row) {
        try {
            return StoredDicom.image(files, crypto(who), row.kekKid, row.fileId, row.sha256);
        } catch (StoredDicom.AlteredException e) {
            Audit.record(audit(), AuditEvent.of(who.tid(), AuditEventType.INTEGRITY_FAILURE, who.sub(),
                    row.id.toString(), AuditOutcome.FAILURE, "original", clock));
            throw e;
        }
    }

    // ---------------------------------------------------------------------------------------------- aides

    private void trace(MedImagePrincipal who, AuditEventType type, UUID image, String reason) {
        if (!Audit.record(audit(), AuditEvent.of(who.tid(), type, who.sub(), image.toString(), AuditOutcome.SUCCESS,
                reason, clock))) {
            throw new ServiceUnavailableException(ProcessingQueue.RETRY_AFTER_SECONDS);
        }
    }

    /** Second événement : l'opération annoncée n'a pas été enregistrée. Un échec d'écriture est déjà signalé par Audit. */
    private void failure(MedImagePrincipal who, AuditEventType type, UUID image) {
        Audit.record(audit(), AuditEvent.of(who.tid(), type, who.sub(), image.toString(), AuditOutcome.FAILURE,
                "not_recorded", clock));
    }

    private static boolean uniqueViolation(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SQLException sql) {
                return "23505".equals(sql.getSQLState());
            }
        }
        return false;
    }

    private CryptoService crypto(MedImagePrincipal who) {
        return new CryptoService(keys(who));
    }

    private TenantKeyProvider keys(MedImagePrincipal who) {
        return new TenantKeyProvider(sessions(), who.tid(), keks);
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
