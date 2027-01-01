package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Copie reçue. Écrite par {@code deposit_reception()} seulement, jamais par l'application. */
@Entity(name = "Reception")
@Table(name = "reception")
public class ReceptionRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "emission_id", nullable = false)
    public UUID emissionId;

    @Column(name = "recipient_subject", nullable = false)
    public UUID recipientSubject;

    @Column(name = "sender_label", nullable = false)
    public String senderLabel;

    @Column(name = "flow", nullable = false)
    public String flow;

    @Column(name = "modality", nullable = false)
    public String modality;

    @Column(name = "degraded", nullable = false)
    public boolean degraded;

    @Column(name = "file_id", nullable = false)
    public UUID fileId;

    @Column(name = "kek_kid", nullable = false)
    public int kekKid;

    @Column(name = "copy_sha256", nullable = false)
    public byte[] copySha256;

    @Column(name = "received_at", nullable = false)
    public Instant receivedAt;
}
