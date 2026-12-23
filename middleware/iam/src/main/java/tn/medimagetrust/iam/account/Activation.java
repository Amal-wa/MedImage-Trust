package tn.medimagetrust.iam.account;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

/**
 * Code d'activation émis pour un compte (table {@code account_activation}) : usage unique, 24 heures, condensat
 * Argon2id seulement.
 *
 * @param id        identifiant technique
 * @param account   compte à activer
 * @param purpose   usage
 * @param codePhc   Argon2id du code, au format PHC
 * @param createdBy administrateur qui l'a émis
 * @param createdAt émission
 * @param expiresAt échéance
 */
public record Activation(UUID id, UUID account, Purpose purpose, String codePhc, UUID createdBy, Instant createdAt,
                         Instant expiresAt) {

    /** Durée de validité. */
    public static final Duration VALIDITY = Duration.ofHours(24);

    /** Usage d'un code. */
    public enum Purpose {
        /** Compte neuf : le titulaire choisit son mot de passe et enrôle son second facteur. */
        CREATION("creation"),
        /** Second facteur réinitialisé : le mot de passe actuel reste exigé. */
        SECOND_FACTOR("second_facteur");

        private final String code;

        Purpose(String code) {
            this.code = code;
        }

        /** Valeur en base et dans l'API. */
        public String code() {
            return code;
        }

        public static Purpose of(String code) {
            return Arrays.stream(values()).filter(p -> p.code.equals(code)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("Usage inconnu"));
        }
    }

    public Activation {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(account, "account");
        Objects.requireNonNull(purpose, "purpose");
        Objects.requireNonNull(codePhc, "codePhc");
        Objects.requireNonNull(createdBy, "createdBy");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }

    /** Aucun condensat dans les journaux. */
    @Override
    public String toString() {
        return "Activation[" + account + ", " + purpose.code + ", " + expiresAt + "]";
    }
}
