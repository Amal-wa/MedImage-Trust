package tn.medimagetrust.api.emission;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.ServiceUnavailableException;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.EmissionRepository_;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.data.ReceptionRow;
import tn.medimagetrust.api.images.ImageConflictException;
import tn.medimagetrust.api.images.PreviewRenderer;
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
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.Markability;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Copies reçues (CU15) : liste, détail, aperçu, téléchargement, pour le compte destinataire seulement.
 *
 * <p>Un autre compte, même du même établissement, reçoit la réponse d'une copie inexistante. Le fichier est celui déposé
 * pour ce destinataire, chiffré avec la KEK de son établissement ; il est comparé à son empreinte à chaque lecture.
 * L'aperçu et le téléchargement sont inscrits au journal avant l'envoi : journal indisponible, rien n'est envoyé.</p>
 */
@ApplicationScoped
public class ReceptionService {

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
    public ReceptionService() {
        this.given = null;
        this.givenAudit = null;
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests). */
    public ReceptionService(DataSessions sessions, KekStore keks, EncryptedFileStore files, ProcessingQueue queue,
                            AuditSink audit, Clock clock) {
        this.given = Objects.requireNonNull(sessions, "sessions");
        this.keks = Objects.requireNonNull(keks, "magasin");
        this.files = Objects.requireNonNull(files, "fichiers");
        this.queue = Objects.requireNonNull(queue, "file");
        this.givenAudit = () -> Optional.ofNullable(audit);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Page des copies reçues, les plus récentes d'abord, après {@code from}. */
    public Page<ReceptionRow> list(MedImagePrincipal who, Page.Position from, int size) {
        return sessions().inTransaction(who.tid(),
                s -> new EmissionRepository_(s).received(UUID.fromString(who.sub()), from, size));
    }

    /** Copie reçue par ce compte ; vide pour tout autre. */
    public Optional<ReceptionRow> find(MedImagePrincipal who, UUID emission) {
        return sessions().inTransaction(who.tid(),
                s -> new EmissionRepository_(s).reception(emission, UUID.fromString(who.sub())));
    }

    /**
     * Aperçu PNG ; vide si la copie est introuvable.
     *
     * @throws ImageConflictException annotation incrustée déclarée : ses pixels peuvent porter un nom, jamais affichés
     */
    public Optional<byte[]> preview(MedImagePrincipal who, UUID emission) {
        return find(who, emission).map(row -> queue.render(() -> {
            DicomImage image = StoredDicom.parse(read(who, row));
            if (image.markability() == Markability.BURNED_IN_ANNOTATION) {
                throw new ImageConflictException();
            }
            byte[] png = PreviewRenderer.preview(image.image());
            trace(who, AuditEventType.COPY_PREVIEW, emission, "preview");
            return png;
        }));
    }

    /**
     * Octets de la copie, à envoyer dans une place réservée ({@link ProcessingQueue#beginDownload}) ; vide si elle est
     * introuvable.
     */
    public Optional<byte[]> download(MedImagePrincipal who, UUID emission) {
        return find(who, emission).map(row -> {
            byte[] file = read(who, row);
            trace(who, AuditEventType.DOWNLOAD, emission, "download");
            return file;
        });
    }

    private byte[] read(MedImagePrincipal who, ReceptionRow row) {
        try {
            return StoredDicom.bytes(files, new CryptoService(new TenantKeyProvider(sessions(), who.tid(), keks)),
                    row.kekKid, row.fileId, row.copySha256);
        } catch (StoredDicom.AlteredException e) {
            Audit.record(audit(), AuditEvent.of(who.tid(), AuditEventType.INTEGRITY_FAILURE, who.sub(),
                    row.emissionId.toString(), AuditOutcome.FAILURE, "copy", clock));
            throw e;
        }
    }

    private void trace(MedImagePrincipal who, AuditEventType type, UUID emission, String reason) {
        if (!Audit.record(audit(), AuditEvent.of(who.tid(), type, who.sub(), emission.toString(), AuditOutcome.SUCCESS,
                reason, clock))) {
            throw new ServiceUnavailableException(ProcessingQueue.RETRY_AFTER_SECONDS);
        }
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
