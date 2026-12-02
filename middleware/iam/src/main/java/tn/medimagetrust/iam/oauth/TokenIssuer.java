package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.common.token.Footer;
import tn.medimagetrust.common.token.PasetoV4Public;
import tn.medimagetrust.iam.keys.SigningKeyProvider;
import tn.medimagetrust.iam.store.Account;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Émission des jetons d'accès PASETO {@code v4.public} : signés par la clé courante ({@link SigningKeyProvider}),
 * pied {@code {"kid": paserkId}} ({@link Footer}), revendications de {@link AccessTokenClaims} : {@code iss},
 * {@code sub} pseudonyme (uuid du compte), {@code aud} ({@code medimage-api} et {@code medimage-iam}), {@code iat},
 * {@code nbf}, {@code exp ≤ iat + 5 min}, {@code jti} aléatoire de 128 bits, {@code roles}, {@code auth_time},
 * {@code amr}, {@code fph} (empreinte d'un cookie {@code __Secure-Fgp} neuf) et {@code etab}.
 *
 * <p><b>Rotation.</b> Quand la clé courante change, un événement {@code KEY_ROTATION} est écrit avant le premier
 * jeton signé par la nouvelle clé ; si l'audit échoue, aucun jeton n'est émis (échec fermé).</p>
 */
public final class TokenIssuer {

    /** Jeton émis. */
    public record Issued(String accessToken, String jti, Instant expiresAt, String fingerprintCookie) {
        @Override
        public String toString() {
            return "Issued[jeton masqué, " + expiresAt + "]";
        }
    }

    private final OAuthSettings settings;
    private final SigningKeyProvider keys;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;
    private final SecureRandom random;
    private volatile String lastKey;

    public TokenIssuer(OAuthSettings settings, SigningKeyProvider keys, Supplier<Optional<AuditSink>> audit,
                       Clock clock, SecureRandom random) {
        this.settings = Objects.requireNonNull(settings, "settings");
        this.keys = Objects.requireNonNull(keys, "keys");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
    }

    /** Jeton d'accès pour le compte, avec l'instant et les méthodes de la dernière authentification forte. */
    public Issued issue(Account account, Instant authTime, List<String> amr) {
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        SigningKeyProvider.SigningKey key = keys.current(now);
        recordRotation(key.paserkId());
        Instant exp = now.plus(settings.accessTtl());
        if (exp.isAfter(now.plus(AccessTokenVerifier.MAX_LIFETIME))) {
            throw new IllegalStateException("Durée de vie du jeton trop longue");
        }
        String jti = randomId(16);
        FingerprintCookie.Fingerprint fingerprint = FingerprintCookie.generate();
        AccessTokenClaims claims = new AccessTokenClaims(settings.issuer(), account.id().toString(),
                settings.audiences(), now, now, exp, jti, account.roles(), authTime, amr, fingerprint.hash(),
                account.etab());
        String token = PasetoV4Public.sign(claims.toJson(), new Footer(key.paserkId()).toBytes(),
                AccessTokenVerifier.IMPLICIT_ASSERTION, key.privateKey());
        return new Issued(token, jti, exp, fingerprint.cookieValue());
    }

    /** Identifiant aléatoire en base64url ({@code bytes} octets de {@link SecureRandom}). */
    String randomId(int bytes) {
        byte[] b = new byte[bytes];
        random.nextBytes(b);
        return Base64Url.encode(b);
    }

    private synchronized void recordRotation(String paserkId) {
        if (paserkId.equals(lastKey)) {
            return;
        }
        boolean written = Audit.record(audit.get(), AuditEvent.of(AuditEventType.KEY_ROTATION, "system", null,
                AuditOutcome.SUCCESS, lastKey == null ? "key_loaded" : "key_activated", clock));
        if (!written) {
            throw new IllegalStateException("Rotation de clé non auditée : émission refusée");
        }
        SafeLog.info("Clé de signature des jetons active : {0}", paserkId);
        lastKey = paserkId;
    }
}
