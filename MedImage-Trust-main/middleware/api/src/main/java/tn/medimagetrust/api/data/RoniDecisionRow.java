package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Décision d'une personne sur le masque RONI. Ajout seul, une par image. */
@Entity(name = "RoniDecision")
@Table(name = "roni_decision")
public class RoniDecisionRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "id", nullable = false)
    public UUID id;

    @Column(name = "image_id", nullable = false)
    public UUID imageId;

    @Column(name = "mask_sha256", nullable = false)
    public byte[] maskSha256;

    @Column(name = "profile_version", nullable = false)
    public short profileVersion;

    @Column(name = "decision", nullable = false)
    public String decision;

    @Column(name = "reason")
    public String reason;

    @Column(name = "no_burned_text", nullable = false)
    public boolean noBurnedText;

    @Column(name = "decided_by", nullable = false)
    public UUID decidedBy;

    @Column(name = "decided_at", nullable = false, insertable = false, updatable = false)
    public Instant decidedAt;
}
