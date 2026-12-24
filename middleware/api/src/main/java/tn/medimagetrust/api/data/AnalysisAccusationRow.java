package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Destinataire dont le score dépasse le seuil du rapport ; la base refuse toute autre ligne. */
@Entity(name = "AnalysisAccusation")
@Table(name = "analysis_accusation")
@IdClass(AnalysisAccusationRow.Key.class)
public class AnalysisAccusationRow {

    /** Clé dans le tenant de la session. */
    public record Key(UUID jobId, UUID recipientId) {
    }

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "job_id", nullable = false)
    public UUID jobId;

    @Id
    @Column(name = "recipient_id", nullable = false)
    public UUID recipientId;

    @Column(name = "score", nullable = false)
    public double score;

    @Column(name = "confidence", nullable = false)
    public String confidence;
}
