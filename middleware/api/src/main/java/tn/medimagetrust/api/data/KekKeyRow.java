package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Numéro de KEK d'un tenant : jamais un octet de clé. */
@Entity(name = "KekKey")
@Table(name = "kek_key")
public class KekKeyRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "kid", nullable = false)
    public int kid;

    @Column(name = "status", nullable = false)
    public String status;

    @Column(name = "created_at", nullable = false, insertable = false, updatable = false)
    public Instant createdAt;

    @Column(name = "retired_at", insertable = false)
    public Instant retiredAt;

    /** Dernier export hors ligne de cette KEK ; {@code null} : jamais exportée. */
    @Column(name = "exported_at", insertable = false, updatable = false)
    public Instant exportedAt;
}
