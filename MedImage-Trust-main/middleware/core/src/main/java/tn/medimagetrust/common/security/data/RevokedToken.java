package tn.medimagetrust.common.security.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Jeton d'accès révoqué (table {@code revoked_token} de {@code iam/db/migration/V3__iam.sql}) : {@code jti}, gardé jusqu'à son
 * expiration. Écrit par iam (rôle {@code iam_app}), lu par api (rôle {@code revocation_reader}, lecture seule).
 * Clé {@code (tenant_id, jti)} ({@code iam/db/migration/V5__iam_multi_tenant.sql}) : {@code tenant_id} est le discriminant
 * Hibernate ({@link TenantId}), rempli et filtré d'après le tenant de la session, et la Row-Level Security
 * PostgreSQL impose le même tenant à la base.
 */
@Entity
@Table(name = "revoked_token")
public class RevokedToken {

    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    private UUID tenantId;

    @Id
    @Column(name = "jti", nullable = false)
    private String jti;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    /** Pour Jakarta Persistence. */
    protected RevokedToken() {
    }

    public RevokedToken(String jti, Instant expiresAt) {
        this.jti = jti;
        this.expiresAt = expiresAt;
    }

    public String getJti() {
        return jti;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }
}
