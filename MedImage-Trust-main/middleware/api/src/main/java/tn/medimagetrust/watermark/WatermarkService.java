package tn.medimagetrust.watermark;

import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.Ed25519;
import tn.medimagetrust.embedding.Digests;
import tn.medimagetrust.embedding.LsbChannel;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniDetector;
import tn.medimagetrust.embedding.RoniProfile;

/**
 * Service métier de génération et vérification de la preuve signée W (208 octets).
 * Conforme aux exigences SEC-D03, SEC-K03, SEC-K05 et SEC-A04.
 *
 * <p>Les condensats viennent de {@link Digests} et le {@code fCommit} de {@code FingerprintService.prepare} :
 * aucun de ces calculs n'est réécrit ici. La vérification utilise la clé publique du registre, jamais la KEK.</p>
 */
public final class WatermarkService {

    private final CryptoService cryptoService;
    private final PublicKeyStatusRegistry keyRegistry;

    public WatermarkService(CryptoService cryptoService, PublicKeyStatusRegistry keyRegistry) {
        this.cryptoService = Objects.requireNonNull(cryptoService, "cryptoService requis");
        this.keyRegistry = Objects.requireNonNull(keyRegistry, "keyRegistry requis");
    }

    /** Génère et signe la partition W complète (208 octets). */
    public byte[] generateWatermark(
            int kid,
            int issuerId,
            UUID emissionId,
            Instant issuedAt,
            FlowType flow,
            byte[] roiDigest,
            byte[] maskDigest,
            byte[] sDigest,
            byte[] fCommit) {
        byte[] header144 = WatermarkPayload.serializeUnsignedHeader(
                kid, issuerId, emissionId, issuedAt, flow, roiDigest, maskDigest, sDigest, fCommit);
        // Message signé = "MIT-W-v1" ‖ 0x00 ‖ en-tête(144) : le préfixe est ajouté ici, une seule fois ;
        // CryptoService.signBytes signe les octets tels quels (clé SK dérivée de la KEK, seul le kid actif signe).
        byte[] toSign = WatermarkPayload.buildSignedInput(header144);
        byte[] signature = cryptoService.signBytes(kid, toSign);

        WatermarkPayload payload = new WatermarkPayload(
                WatermarkPayload.VERSION_1, kid, issuerId, emissionId, issuedAt, flow,
                roiDigest, maskDigest, sDigest, fCommit, signature);
        return payload.toBytes();
    }

    /**
     * Vérifie la partition W extraite (208 octets) en mode fail-closed (CU06).
     */
    public VerificationResult verifyWatermark(
            byte[] extractedW,
            byte[] expectedRoiDigest,
            byte[] expectedMaskDigest,
            byte[] expectedSDigest) {
        // V3. Longueur, version, format
        final WatermarkPayload payload;
        try {
            payload = WatermarkPayload.fromBytes(extractedW);
        } catch (IllegalArgumentException e) {
            return VerificationResult.rejected(VerificationReason.PREUVE_ABSENTE);
        }

        // V4. Résolution du kid dans le registre des clés publiques
        int kid = payload.kid();
        Optional<PublicKeyStatusRegistry.KeyMetadata> keyMetaOpt = keyRegistry.findByKid(kid);
        if (keyMetaOpt.isEmpty()) {
            return VerificationResult.rejected(VerificationReason.CLE_INCONNUE);
        }
        PublicKeyStatusRegistry.KeyMetadata keyMeta = keyMetaOpt.get();
        // Kid absent, sans clé publique, ou appartenant à un autre émetteur : la paire (kid, émetteur) est inconnue
        // du registre. Ce n'est ni une expiration ni une révocation.
        if (keyMeta.publicKey() == null || keyMeta.institutionId() != payload.issuerId()) {
            return VerificationResult.rejected(VerificationReason.CLE_INCONNUE);
        }
        if (!keyMeta.isValidAt(payload.issuedAt())) {
            return VerificationResult.rejected(VerificationReason.CLE_EXPIREE_OU_REVOQUEE);
        }

        // V5. Vérification de la signature Ed25519 avec la clé publique du registre (aucune KEK)
        byte[] raw = payload.toBytes();
        byte[] header144 = Arrays.copyOfRange(raw, 0, WatermarkPayload.HEADER_SIZE);
        byte[] signedInput = WatermarkPayload.buildSignedInput(header144);
        boolean sigOk;
        try {
            sigOk = Ed25519.verify(keyMeta.publicKey(), signedInput, payload.signature());
        } catch (RuntimeException e) {
            return VerificationResult.rejected(VerificationReason.SIGNATURE_INVALIDE);
        }
        if (!sigOk) {
            return VerificationResult.rejected(VerificationReason.SIGNATURE_INVALIDE);
        }

        // V6. Comparaison en temps constant des condensats (SEC-A04)
        if (expectedMaskDigest == null || !MessageDigest.isEqual(payload.maskDigest(), expectedMaskDigest)) {
            return VerificationResult.rejected(VerificationReason.MASQUE_MODIFIE);
        }
        if (expectedRoiDigest == null || !MessageDigest.isEqual(payload.roiDigest(), expectedRoiDigest)) {
            return VerificationResult.rejected(VerificationReason.ROI_MODIFIEE);
        }
        if (expectedSDigest == null || !MessageDigest.isEqual(payload.sDigest(), expectedSDigest)) {
            return VerificationResult.rejected(VerificationReason.PARTITION_S_MODIFIEE);
        }

        return VerificationResult.accepted(payload);
    }

    /**
     * Vérifie une copie : essaie chaque masque candidat de {@link RoniDetector#candidates(PixelImage, int)}, lit W et S
     * dedans, recalcule les condensats avec {@link Digests} et garde le premier candidat dont W se vérifie.
     *
     * <p>{@code effectiveBits} (B_eff) est fourni par l'appelant (le registre) et n'est jamais calculé sur la copie.
     * Échec fermé : sans candidat valide, la copie est refusée avec le motif du candidat le plus avancé.</p>
     */
    public VerificationResult verifyCopy(PixelImage copy, int effectiveBits) {
        if (copy == null) {
            return VerificationResult.rejected(VerificationReason.PREUVE_ABSENTE);
        }
        // Un masque à la fois : tous ensemble, ils prendraient jusqu'à 650 Mio à 36 millions de pixels.
        VerificationResult[] meilleur = {VerificationResult.rejected(VerificationReason.PREUVE_ABSENTE)};
        try {
            RoniDetector.anyCandidate(copy, effectiveBits, candidat -> {
                VerificationResult r = verifierCandidat(copy, candidat);
                if (r.valid() || profondeur(r.reason()) > profondeur(meilleur[0].reason())) {
                    meilleur[0] = r;
                }
                return r.valid();
            });
        } catch (RuntimeException e) {
            return VerificationResult.rejected(VerificationReason.PREUVE_ABSENTE);
        }
        return meilleur[0];
    }

    private VerificationResult verifierCandidat(PixelImage copy, RoniProfile candidat) {
        try {
            Partitions partitions = Partitions.of(candidat);
            LsbChannel canal = LsbChannel.reader(copy, partitions);
            byte[] w = canal.readW();
            byte[] s = canal.readS();
            // Filtre peu coûteux : un mauvais masque donne presque toujours un W illisible, sans condensat à calculer.
            try {
                WatermarkPayload.fromBytes(w);
            } catch (IllegalArgumentException e) {
                return VerificationResult.rejected(VerificationReason.PREUVE_ABSENTE);
            }
            return verifyWatermark(w, Digests.roiDigest(copy, candidat), Digests.maskDigest(candidat),
                    Digests.sDigest(s));
        } catch (RuntimeException e) {
            return VerificationResult.rejected(VerificationReason.PREUVE_ABSENTE);
        }
    }

    /** Avancement d'un refus dans les contrôles V3 à V6 : plus il est grand, plus le candidat est allé loin. */
    private static int profondeur(VerificationReason reason) {
        return switch (reason) {
            case PREUVE_ABSENTE -> 0;
            case CLE_INCONNUE -> 1;
            case CLE_EXPIREE_OU_REVOQUEE -> 2;
            case SIGNATURE_INVALIDE -> 3;
            case MASQUE_MODIFIE -> 4;
            case ROI_MODIFIEE -> 5;
            case PARTITION_S_MODIFIEE -> 6;
            case CONFORME -> 7;
        };
    }
}
