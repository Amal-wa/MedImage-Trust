package tn.medimagetrust.iam.audit.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/**
 * Ligne de la table {@code audit_log} ({@code api/db/migration/V1__audit_log.sql}, puis {@code 002} : une chaîne par tenant),
 * écrite par iam avec le format commun
 * {@code common.audit.AuditChainFormat}. Le déclencheur d'insertion recalcule le hash et refuse toute entrée qui
 * diffère ; aucune mise à jour ni suppression (droits SELECT et INSERT seulement).
 */
@Entity(name = "AuditLogEntry")
@Table(name = "audit_log")
public class AuditLogEntry {

    @Id
    @Column(name = "seq", nullable = false)
    long seq;

    /**
     * Tenant de la ligne : posé par Hibernate à l'insertion (tenant de la session, {@code DataSessions}) et ajouté à
     * toute requête ; la sécurité au niveau des lignes de PostgreSQL l'impose aussi ({@code iam/db/003}).
     */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "ts_ms", nullable = false)
    long tsMillis;

    @Column(name = "type", nullable = false)
    String type;

    @Column(name = "actor", nullable = false)
    String actor;

    @Column(name = "resource", nullable = false)
    String resource;

    @Column(name = "result", nullable = false)
    String result;

    @Column(name = "corr", nullable = false)
    String corr;

    @Column(name = "digest", nullable = false)
    String digest;

    @Column(name = "prev_hash", nullable = false)
    byte[] prevHash;

    @Column(name = "entry_hash", nullable = false)
    byte[] entryHash;

    /** Pour Jakarta Persistence. */
    protected AuditLogEntry() {
    }

    AuditLogEntry(long seq, long tsMillis, String type, String actor, String resource, String result, String corr,
                  String digest, byte[] prevHash, byte[] entryHash) {
        this.seq = seq;
        this.tsMillis = tsMillis;
        this.type = type;
        this.actor = actor;
        this.resource = resource;
        this.result = result;
        this.corr = corr;
        this.digest = digest;
        this.prevHash = prevHash;
        this.entryHash = entryHash;
    }

    public long getSeq() {
        return seq;
    }

    public byte[] getEntryHash() {
        return entryHash == null ? null : entryHash.clone();
    }
}
