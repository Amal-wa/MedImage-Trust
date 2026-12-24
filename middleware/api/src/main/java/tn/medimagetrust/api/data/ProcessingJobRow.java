package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Traitement asynchrone : état et motif codé, lisibles par son demandeur seulement. */
@Entity(name = "ProcessingJob")
@Table(name = "processing_job")
public class ProcessingJobRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "id", nullable = false)
    public UUID id;

    @Column(name = "kind", nullable = false)
    public String kind;

    @Column(name = "subject", nullable = false)
    public UUID subject;

    @Column(name = "target_id")
    public UUID targetId;

    /** Destinataire d'une émission ; absent des autres traitements. */
    @Column(name = "recipient_id", updatable = false)
    public UUID recipientId;

    @Column(name = "state", nullable = false, insertable = false)
    public String state;

    @Column(name = "reason", insertable = false)
    public String reason;

    @Column(name = "created_at", nullable = false, insertable = false, updatable = false)
    public Instant createdAt;

    @Column(name = "deadline_at", nullable = false)
    public Instant deadlineAt;

    @Column(name = "finished_at", insertable = false)
    public Instant finishedAt;
}
