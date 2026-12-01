package tn.medimagetrust.watermark;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Émission dont la preuve W a été vérifiée (signature, clé du registre, condensats).
 * Sert d'entrée à stego (ouverture du jeton S) et à fingerprint (lecture de F, attribution).
 * Les tableaux sont copiés ; la représentation texte ne contient aucune valeur.
 */
public record VerifiedEmission(
        UUID emissionId,
        int issuerId,
        int kid,
        FlowType flow,
        Instant issuedAt,
        byte[] roiDigest,
        byte[] maskDigest,
        byte[] sDigest,
        byte[] fCommit) {

    public VerifiedEmission {
        Objects.requireNonNull(emissionId);
        Objects.requireNonNull(flow);
        Objects.requireNonNull(issuedAt);
        roiDigest = roiDigest.clone();
        maskDigest = maskDigest.clone();
        sDigest = sDigest.clone();
        fCommit = fCommit.clone();
    }

    static VerifiedEmission from(WatermarkPayload p) {
        return new VerifiedEmission(p.emissionId(), p.issuerId(), p.kid(), p.flow(), p.issuedAt(),
                p.roiDigest(), p.maskDigest(), p.sDigest(), p.fCommit());
    }

    /** Identifiant d'émission sur 16 octets gros-boutiste, tel que l'attendent stego et fingerprint. */
    public byte[] emissionIdBytes() {
        return ByteBuffer.allocate(16)
                .putLong(emissionId.getMostSignificantBits())
                .putLong(emissionId.getLeastSignificantBits())
                .array();
    }

    @Override public byte[] roiDigest() { return roiDigest.clone(); }
    @Override public byte[] maskDigest() { return maskDigest.clone(); }
    @Override public byte[] sDigest() { return sDigest.clone(); }
    @Override public byte[] fCommit() { return fCommit.clone(); }

    @Override
    public String toString() {
        return "VerifiedEmission[valeurs masquées]";
    }
}
