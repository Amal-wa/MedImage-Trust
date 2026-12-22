package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Destinataire de l'annuaire d'un établissement. */
@Entity(name = "Recipient")
@Table(name = "recipient")
public class RecipientRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "id", nullable = false)
    public UUID id;

    @Column(name = "label", nullable = false)
    public String label;

    @Column(name = "institution", nullable = false)
    public String institution;

    @Column(name = "flow", nullable = false)
    public String flow;

    @Column(name = "recipient_tenant_id", nullable = false)
    public UUID recipientTenantId;

    @Column(name = "recipient_subject", nullable = false)
    public UUID recipientSubject;

    @Column(name = "active", nullable = false)
    public boolean active;
}
