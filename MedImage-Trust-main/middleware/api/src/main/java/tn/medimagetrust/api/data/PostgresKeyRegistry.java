package tn.medimagetrust.api.data;

import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.crypto.Ed25519;
import tn.medimagetrust.crypto.Kid;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Registre des clés publiques de signature de W, lu dans PostgreSQL à chaque appel : une révocation prend effet tout de
 * suite, sur toutes les instances. Lecture par kid exact ({@code signing_key_lookup}), quel que soit l'établissement
 * signataire.
 *
 * <p>Registre illisible : exception, donc vérification refusée (jamais « clé inconnue »).</p>
 */
public final class PostgresKeyRegistry implements PublicKeyStatusRegistry {

    private final DataSessions sessions;
    private final UUID tenant;
    private final Clock clock;

    /** @param tenant tenant de la personne qui vérifie (session de base de données) */
    public PostgresKeyRegistry(DataSessions sessions, UUID tenant, Clock clock) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Override
    public Optional<KeyMetadata> findByKid(int kid) {
        Kid.check(kid);
        try {
            return sessions.inTransaction(tenant, s -> new KeyRepository_(s).lookup(kid)).map(this::metadata);
        } catch (RuntimeException e) {
            SafeLog.error("Registre des clés publiques illisible : vérification refusée");
            throw new IllegalStateException("Registre des clés publiques illisible");
        }
    }

    private KeyMetadata metadata(KeyRepository.PublicKeyRow r) {
        Instant now = clock.instant();
        KeyStatus status = r.revokedAt() != null ? KeyStatus.REVOKED
                : r.validTo() != null && now.isAfter(r.validTo()) ? KeyStatus.EXPIRED : KeyStatus.ACTIVE;
        return new KeyMetadata(r.kid(), r.issuerId(), r.validFrom(), r.validTo(), r.revokedAt(), status,
                Ed25519.publicKeyFromRaw(r.publicKey()));
    }
}
