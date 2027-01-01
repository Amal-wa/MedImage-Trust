package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Relation d'échange autorisée, de ce tenant vers un autre, pour un flux. */
@Entity(name = "TenantExchange")
@Table(name = "tenant_exchange")
@IdClass(TenantExchangeRow.Key.class)
public class TenantExchangeRow {

    /** Clé dans le tenant de la session. */
    public record Key(UUID recipientTenantId, String flow) {
    }

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "recipient_tenant_id", nullable = false)
    public UUID recipientTenantId;

    @Id
    @Column(name = "flow", nullable = false)
    public String flow;

    @Column(name = "active", nullable = false)
    public boolean active;
}
