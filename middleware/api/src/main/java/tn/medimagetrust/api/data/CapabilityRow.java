package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Habilitation nominative, en plus du rôle. */
@Entity(name = "Capability")
@Table(name = "capability")
@IdClass(CapabilityRow.Key.class)
public class CapabilityRow {

    /** Clé dans le tenant de la session. */
    public record Key(UUID subject, String capability) {
    }

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "subject", nullable = false)
    public UUID subject;

    @Id
    @Column(name = "capability", nullable = false)
    public String capability;

    @Column(name = "active", nullable = false)
    public boolean active;
}
