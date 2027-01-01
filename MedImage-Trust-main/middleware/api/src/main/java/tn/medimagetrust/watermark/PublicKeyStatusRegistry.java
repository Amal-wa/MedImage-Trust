package tn.medimagetrust.watermark;

import java.security.PublicKey;
import java.time.Instant;
import java.util.Optional;
import tn.medimagetrust.crypto.Kid;

/** Contrat d'interrogation du registre des clés publiques (key_registry) pour vérifier kid et validité. */
public interface PublicKeyStatusRegistry {

    enum KeyStatus {
        ACTIVE,
        EXPIRED,
        REVOKED
    }

    /**
     * Métadonnées d'une clé publique. Le {@code kid} est un entier sur 16 bits ({@code 0} à {@code 65 535}), comme
     * dans la charge W et partout ailleurs ({@link Kid}).
     */
    record KeyMetadata(int kid, int institutionId, Instant validFrom, Instant validTo, Instant revokedAt,
                       KeyStatus status, PublicKey publicKey) {
        public KeyMetadata {
            Kid.check(kid);
        }

        public boolean isValidAt(Instant issuedAt) {
            if (issuedAt == null || issuedAt.isBefore(validFrom)) {
                return false;
            }
            // Clé révoquée : refus total. La date de W est écrite par celui qui signe,
            // une clé volée pourrait antidater une copie.
            if (status == KeyStatus.REVOKED) {
                return false;
            }
            // Clé retirée (rotation) : valide pour les copies signées avant la date de retrait.
            if (status == KeyStatus.EXPIRED && validTo == null) {
                return false;
            }
            return validTo == null || !issuedAt.isAfter(validTo);
        }
    }

    /** Métadonnées du kid (entier sur 16 bits) ; vide si le kid est inconnu du registre. */
    Optional<KeyMetadata> findByKid(int kid);
}
