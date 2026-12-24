package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code account} ({@code iam/db/migration/V3__iam.sql}). {@code created_at} n'est pas lu : sa valeur par
 * défaut ({@code now()}) est posée par la base. Les mises à jour passent par des requêtes JDQL ciblées
 * ({@link IamRepository}), jamais par une mise à jour de l'entité entière : le rôle {@code iam_app} n'a le droit
 * UPDATE que sur les colonnes de connexion.
 */
@Entity(name = "Account")
@Table(name = "account")
public class AccountEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /**
     * Tenant de la ligne : posé par Hibernate à l'insertion (tenant de la session, {@code DataSessions}) et ajouté à
     * toute requête ; la sécurité au niveau des lignes de PostgreSQL l'impose aussi ({@code iam/db/003}).
     */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "login", nullable = false)
    String login;

    /** Nul : compte à activer (V11__iam_account_api.sql). */
    @Column(name = "password_phc")
    String passwordPhc;

    @Column(name = "totp_secret_enc")
    byte[] totpSecretEnc;

    @Column(name = "totp_confirmed", nullable = false)
    boolean totpConfirmed;

    @Column(name = "totp_pending_enc")
    byte[] totpPendingEnc;

    @Column(name = "totp_last_step", nullable = false)
    long totpLastStep;

    @JdbcTypeCode(SqlTypes.ARRAY)
    @Column(name = "roles", nullable = false)
    String[] roles;

    @Column(name = "etab", nullable = false)
    String etab;

    @Column(name = "failed_count", nullable = false)
    int failedCount;

    @Column(name = "failure_window_start")
    Instant failureWindowStart;

    @Column(name = "lockout_level", nullable = false)
    int lockoutLevel;

    @Column(name = "locked_until")
    Instant lockedUntil;

    /** Compte désactivé par un administrateur (V6__iam_account_admin.sql). */
    @Column(name = "disabled", nullable = false)
    boolean disabled;

    /** Une session authentifiée avant cet instant n'est plus prolongée (V11__iam_account_api.sql). */
    @Column(name = "sessions_from")
    Instant sessionsFrom;

    /** Version des rôles : lue seulement, écrite par le déclencheur de V13__iam_roles_version.sql. */
    @Column(name = "roles_version", nullable = false, insertable = false, updatable = false)
    int rolesVersion;

    /** Pour Jakarta Persistence. */
    protected AccountEntity() {
    }

    AccountEntity(UUID id, String login, String passwordPhc, byte[] totpSecretEnc, boolean totpConfirmed,
                  byte[] totpPendingEnc, long totpLastStep, String[] roles, String etab, int failedCount,
                  Instant failureWindowStart, int lockoutLevel, Instant lockedUntil) {
        this.id = id;
        this.login = login;
        this.passwordPhc = passwordPhc;
        this.totpSecretEnc = totpSecretEnc;
        this.totpConfirmed = totpConfirmed;
        this.totpPendingEnc = totpPendingEnc;
        this.totpLastStep = totpLastStep;
        this.roles = roles;
        this.etab = etab;
        this.failedCount = failedCount;
        this.failureWindowStart = failureWindowStart;
        this.lockoutLevel = lockoutLevel;
        this.lockedUntil = lockedUntil;
    }
}
