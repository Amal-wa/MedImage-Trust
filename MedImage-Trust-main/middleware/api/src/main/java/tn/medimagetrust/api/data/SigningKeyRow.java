package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/** Clé publique Ed25519 enregistrée (signature de W ou ancrage du journal). */
@Entity(name = "SigningKey")
@Table(name = "signing_key")
@IdClass(SigningKeyRow.Key.class)
public class SigningKeyRow {

    /** Clé dans le tenant de la session. */
    public record Key(Integer kid, String usage) {
    }

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "kid", nullable = false)
    public int kid;

    @Id
    @Column(name = "usage", nullable = false)
    public String usage;

    @Column(name = "public_key", nullable = false)
    public byte[] publicKey;

    @Column(name = "valid_from", nullable = false)
    public Instant validFrom;

    @Column(name = "valid_to", insertable = false)
    public Instant validTo;

    @Column(name = "revoked_at", insertable = false, updatable = false)
    public Instant revokedAt;

    @Column(name = "revocation_reason", insertable = false)
    public String revocationReason;

    @Column(name = "created_at", nullable = false, insertable = false, updatable = false)
    public Instant createdAt;
}
