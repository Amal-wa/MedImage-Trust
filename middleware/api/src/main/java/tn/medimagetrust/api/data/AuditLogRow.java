package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Entrée du journal chaîné du tenant. Ajout seul ; le déclencheur de la base recalcule le hash. */
@Entity(name = "AuditLog")
@Table(name = "audit_log")
public class AuditLogRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "seq", nullable = false)
    public long seq;

    @Column(name = "ts_ms", nullable = false)
    public long tsMs;

    @Column(name = "type", nullable = false)
    public String type;

    @Column(name = "actor", nullable = false)
    public String actor;

    @Column(name = "resource", nullable = false)
    public String resource;

    @Column(name = "result", nullable = false)
    public String result;

    @Column(name = "corr", nullable = false)
    public String corr;

    @Column(name = "digest", nullable = false)
    public String digest;

    @Column(name = "prev_hash", nullable = false)
    public byte[] prevHash;

    @Column(name = "entry_hash", nullable = false)
    public byte[] entryHash;
}
