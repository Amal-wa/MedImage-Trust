package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;
import tn.medimagetrust.iam.account.Activation;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code account_activation} ({@code V11__iam_account_api.sql}) : code d'activation à usage unique,
 * condensat Argon2id seulement. Une ligne n'est jamais modifiée, sauf {@code closed_at}.
 */
@Entity(name = "AccountActivation")
@Table(name = "account_activation")
public class AccountActivationEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Posé par Hibernate à l'insertion (tenant de la session) et ajouté à toute requête, comme sur {@code account}. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "account_id", nullable = false)
    UUID accountId;

    @Column(name = "purpose", nullable = false)
    String purpose;

    @Column(name = "code_phc", nullable = false)
    String codePhc;

    @Column(name = "created_by", nullable = false)
    UUID createdBy;

    @Column(name = "created_at", nullable = false)
    Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    Instant expiresAt;

    /** Pseudonyme de l'adresse de l'administrateur ({@code V12__iam_sessions_password_reset.sql}) ; nul : inconnue. */
    @Column(name = "origin_ip")
    String originIp;

    /** Code utilisé, remplacé ou annulé ; nul : ouvert. */
    @Column(name = "closed_at")
    Instant closedAt;

    /** Pour Jakarta Persistence. */
    protected AccountActivationEntity() {
    }

    AccountActivationEntity(Activation a) {
        this.id = a.id();
        this.accountId = a.account();
        this.purpose = a.purpose().code();
        this.codePhc = a.codePhc();
        this.createdBy = a.createdBy();
        this.createdAt = a.createdAt();
        this.expiresAt = a.expiresAt();
        this.originIp = a.originIp();
    }

    Activation toActivation() {
        return new Activation(id, accountId, Activation.Purpose.of(purpose), codePhc, createdBy, createdAt, expiresAt,
                originIp);
    }
}
