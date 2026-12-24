package tn.medimagetrust.iam.oauth;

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

/**
 * Émission des jetons d'accès PASETO {@code v4.public} : signés par la clé courante ({@link SigningKeyProvider}),
 * pied {@code {"kid": paserkId}} ({@link Footer}), revendications de {@link AccessTokenClaims} : {@code iss},
 * {@code sub} pseudonyme (uuid du compte), {@code tid} (tenant du compte), {@code aud} ({@code medimage-api} et {@code medimage-iam}), {@code iat},
 * {@code nbf}, {@code exp ≤ iat + 5 min}, {@code jti} aléatoire de 128 bits, {@code roles}, {@code auth_time},
 * {@code amr}, {@code fph} (empreinte d'un cookie {@code __Secure-Fgp} neuf), {@code etab} et {@code fam} (famille de
 * la connexion : un rejeu ou une déconnexion l'inscrit dans la liste de révocation, et le jeton est refusé)
 * et {@code roles_version} (rôles du compte changés depuis : jeton refusé).
 *
 * <p><b>Sans état.</b> Aucun souvenir de la clé précédente : l'événement {@code KEY_ROTATION} est écrit par le script
 * de rotation ({@code scripts/wildfly/iam-rotate-key.sh}, outil {@code iam.cli.RecordKeyRotation}) avant que la
 * nouvelle clé n'entre dans le magasin. Un journal tenu par une instance serait faux à plusieurs instances.</p>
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
    private final Clock clock;
    private final SecureRandom random;

    public TokenIssuer(OAuthSettings settings, SigningKeyProvider keys, Clock clock, SecureRandom random) {
        this.settings = Objects.requireNonNull(settings, "settings");
        this.keys = Objects.requireNonNull(keys, "keys");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.random = Objects.requireNonNull(random, "random");
    }

    /**
     * Jeton d'accès pour le compte, avec l'instant et les méthodes de la dernière authentification forte.
     *
     * @param family famille de la connexion ({@code fam}), ou null
     */
    public Issued issue(Account account, Instant authTime, List<String> amr, String family) {
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        SigningKeyProvider.SigningKey key = keys.current(now);
        Instant exp = now.plus(settings.accessTtl());
        if (exp.isAfter(now.plus(AccessTokenVerifier.MAX_LIFETIME))) {
            throw new IllegalStateException("Durée de vie du jeton trop longue");
        }
        String jti = randomId(16);
        FingerprintCookie.Fingerprint fingerprint = FingerprintCookie.generate();
        AccessTokenClaims claims = new AccessTokenClaims(settings.issuer(), account.id().toString(),
                account.tenant().toString(), settings.audiences(), now, now, exp, jti, account.roles(), authTime, amr, fingerprint.hash(),
                account.etab(), family, account.rolesVersion());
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
}
