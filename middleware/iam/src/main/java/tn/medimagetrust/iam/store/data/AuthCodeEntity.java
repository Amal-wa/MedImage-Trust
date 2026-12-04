package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

/** Ligne de la table {@code auth_code} : condensat SHA-256 du code d'autorisation, usage unique. */
@Entity(name = "AuthCode")
@Table(name = "auth_code")
public class AuthCodeEntity {

    @Id
    @Column(name = "code_hash", nullable = false)
    byte[] codeHash;

    @Column(name = "account_id", nullable = false)
    UUID accountId;

    @Column(name = "client_id", nullable = false)
    String clientId;

    @Column(name = "redirect_uri", nullable = false)
    String redirectUri;

    @Column(name = "code_challenge", nullable = false)
    String codeChallenge;

    @Column(name = "auth_time", nullable = false)
    Instant authTime;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "amr", nullable = false)
    String[] amr;

    @Column(name = "expires_at", nullable = false)
    Instant expiresAt;

    @Column(name = "used_at")
    Instant usedAt;

    @Column(name = "family_id")
    UUID familyId;

    @Column(name = "access_jti")
    String accessJti;

    @Column(name = "access_exp")
    Instant accessExp;

    /** Pour Jakarta Persistence. */
    protected AuthCodeEntity() {
    }

    AuthCodeEntity(byte[] codeHash, UUID accountId, String clientId, String redirectUri, String codeChallenge,
                   Instant authTime, String[] amr, Instant expiresAt) {
        this.codeHash = codeHash;
        this.accountId = accountId;
        this.clientId = clientId;
        this.redirectUri = redirectUri;
        this.codeChallenge = codeChallenge;
        this.authTime = authTime;
        this.amr = amr;
        this.expiresAt = expiresAt;
    }
}
