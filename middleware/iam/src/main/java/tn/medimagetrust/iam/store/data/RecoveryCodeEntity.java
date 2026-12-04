package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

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
