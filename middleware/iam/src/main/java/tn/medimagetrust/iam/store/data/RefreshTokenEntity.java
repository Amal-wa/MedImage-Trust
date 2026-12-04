package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

/** Ligne de la table {@code refresh_token} : condensat SHA-256 du jeton opaque, rotation, famille. */
@Entity(name = "RefreshToken")
@Table(name = "refresh_token")
public class RefreshTokenEntity {

    @Id
    @Column(name = "token_hash", nullable = false)
    byte[] tokenHash;

    @Column(name = "family_id", nullable = false)
    UUID familyId;

    @Column(name = "account_id", nullable = false)
    UUID accountId;

    @Column(name = "client_id", nullable = false)
    String clientId;

    @Column(name = "auth_time", nullable = false)
    Instant authTime;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "amr", nullable = false)
    String[] amr;

    @Column(name = "issued_at", nullable = false)
    Instant issuedAt;

    @Column(name = "expires_at", nullable = false)
    Instant expiresAt;

    @Column(name = "family_expires_at", nullable = false)
    Instant familyExpiresAt;

    @Column(name = "used_at")
    Instant usedAt;

    @Column(name = "revoked_at")
    Instant revokedAt;

    @Column(name = "access_jti")
    String accessJti;

    @Column(name = "access_exp")
    Instant accessExp;

    /** Pour Jakarta Persistence. */
    protected RefreshTokenEntity() {
    }

    RefreshTokenEntity(byte[] tokenHash, UUID familyId, UUID accountId, String clientId, Instant authTime,
                       String[] amr, Instant issuedAt, Instant expiresAt, Instant familyExpiresAt) {
        this.tokenHash = tokenHash;
        this.familyId = familyId;
        this.accountId = accountId;
        this.clientId = clientId;
        this.authTime = authTime;
        this.amr = amr;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.familyExpiresAt = familyExpiresAt;
    }
}
