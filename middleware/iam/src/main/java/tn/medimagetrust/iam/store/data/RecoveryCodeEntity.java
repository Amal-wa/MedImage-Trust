package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code recovery_code} : code de secours (Argon2id, PHC), usage unique. Identifiant tiré de la
 * séquence de la colonne {@code BIGSERIAL} ; {@code created_at} est posé par la base.
 */
@Entity(name = "RecoveryCode")
@Table(name = "recovery_code")
public class RecoveryCodeEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    @Column(name = "id", nullable = false)
    Long id;

    /**
     * Tenant de la ligne : posé par Hibernate à l'insertion (tenant de la session, {@code DataSessions}) et ajouté à
     * toute requête ; la sécurité au niveau des lignes de PostgreSQL l'impose aussi ({@code iam/db/003}).
     */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "account_id", nullable = false)
    UUID accountId;

    @Column(name = "code_phc", nullable = false)
    String codePhc;

    @Column(name = "used_at")
    Instant usedAt;

    /** Pour Jakarta Persistence. */
    protected RecoveryCodeEntity() {
    }

    RecoveryCodeEntity(UUID accountId, String codePhc) {
        this.accountId = accountId;
        this.codePhc = codePhc;
    }
}
