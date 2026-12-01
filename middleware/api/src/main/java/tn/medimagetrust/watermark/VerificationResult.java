package tn.medimagetrust.watermark;

import java.util.Optional;

public record VerificationResult(
        boolean valid,
        VerificationReason reason,
        WatermarkPayload payload
) {
    public static VerificationResult accepted(WatermarkPayload payload) {
        return new VerificationResult(true, VerificationReason.CONFORME, payload);
    }

    public static VerificationResult rejected(VerificationReason reason) {
        return new VerificationResult(false, reason, null);
    }

    /** Émission vérifiée, vide si la vérification a été refusée (échec fermé). */
    public Optional<VerifiedEmission> emission() {
        return valid && payload != null ? Optional.of(VerifiedEmission.from(payload)) : Optional.empty();
    }
}
