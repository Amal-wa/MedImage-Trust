package tn.medimagetrust.common.token;

import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Vérification complète d'un jeton d'accès PASETO {@code v4.public}, dans cet ordre :
 *
 * <ol>
 *   <li>format : en-tête {@code v4.public.} (avant tout décodage), découpage, base64url canonique ;</li>
 *   <li>identifiant de clé PASERK (champ {@code kid} du pied) : lu dans le pied non vérifié, il doit désigner une
 *       clé connue (sinon refus) ;</li>
 *   <li>signature Ed25519 sur {@code PAE(h, m, f, i)} ;</li>
 *   <li>{@code iss} égal à l'émetteur configuré ;</li>
 *   <li>{@code aud} contient l'audience configurée ;</li>
 *   <li>{@code nbf} ≤ maintenant + 30 s et {@code exp} > maintenant − 30 s ;</li>
 *   <li>durée de vie {@code exp − iat} ≤ 5 min (et {@code iat} ni postérieur à {@code exp}, ni dans le futur) ;</li>
 *   <li>{@code tid} présent et canonique (lu par {@link AccessTokenClaims}) ;</li>
 *   <li>{@code jti} présent et non révoqué ; famille ({@code fam}, si présente) non révoquée : un rejeu détecté par iam
 *       inscrit la famille, et tous les jetons d'accès qu'elle a émis sont refusés. La liste est lue <b>dans le
 *       tenant du jeton</b> ({@link Revocations}) : une révocation dans un tenant n'en touche aucun autre ;</li>
 *   <li>session du compte ({@code sub}) encore ouverte à l'instant de son authentification ({@code auth_time}, à défaut
 *       {@code iat}), et rôles du compte inchangés depuis l'émission ({@code roles_version}) : un compte désactivé ou un
 *       rôle retiré est refusé dès la requête suivante.</li>
 * </ol>
 *
 * La moindre erreur, y compris une exception de la recherche de clé ou de la liste de révocation, lève
 * {@link InvalidTokenException} : échec fermé.
 */
public final class AccessTokenVerifier {

    /** Tolérance d'horloge. */
    public static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

    /** Durée de vie maximale d'un jeton d'accès. */
    public static final Duration MAX_LIFETIME = Duration.ofMinutes(5);

    /** Assertion implicite des jetons d'accès : aucune (la même à l'émission dans iam). */
    public static final byte[] IMPLICIT_ASSERTION = new byte[0];

    private final String issuer;
    private final String audience;
    private final Function<String, Optional<PublicKey>> keys;
    private final Revocations revoked;
    private final Clock clock;

    /** Liste de révocation et état des sessions, lus dans un tenant ({@code tid} du jeton). */
    public interface Revocations {
        /**
         * @return vrai si {@code id} est inscrit dans la liste du tenant {@code tid}
         * @throws RuntimeException liste illisible : le jeton est refusé
         */
        boolean isRevoked(String tid, String id);

        /**
         * @param rolesVersion version des rôles portée par le jeton, ou null (absente)
         * @return vrai si le compte {@code sub} n'accepte plus une session authentifiée à {@code authTime}, ou si ses rôles
         *         ont changé depuis l'émission du jeton
         * @throws RuntimeException état illisible : le jeton est refusé
         */
        boolean isSessionClosed(String tid, String sub, Instant authTime, Integer rolesVersion);
    }

    /**
     * @param issuer   émetteur attendu
     * @param audience audience attendue
     * @param keys     recherche d'une clé publique par identifiant PASERK (vide : clé inconnue)
     * @param revoked  vrai si le {@code jti} est révoqué, quel que soit le tenant (listes de test à un seul tenant ;
     *                 la production passe par {@link #ofTenants})
     * @param clock    horloge (injectable pour les tests)
     */
    public AccessTokenVerifier(String issuer, String audience, Function<String, Optional<PublicKey>> keys,
                               Predicate<String> revoked, Clock clock) {
        this(issuer, audience, keys, tenantBlind(revoked), clock);
    }

    private AccessTokenVerifier(String issuer, String audience, Function<String, Optional<PublicKey>> keys,
                                Revocations revoked, Clock clock) {
        if (issuer == null || issuer.isBlank() || audience == null || audience.isBlank()) {
            throw new IllegalArgumentException("Émetteur et audience requis");
        }
        this.issuer = issuer;
        this.audience = audience;
        this.keys = Objects.requireNonNull(keys, "keys");
        this.revoked = Objects.requireNonNull(revoked, "revoked");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Vérificateur dont la liste de révocation est lue dans le tenant ({@code tid}) du jeton : forme de production
     * (api et iam).
     */
    public static AccessTokenVerifier ofTenants(String issuer, String audience,
                                                Function<String, Optional<PublicKey>> keys, Revocations revoked,
                                                Clock clock) {
        return new AccessTokenVerifier(issuer, audience, keys, Objects.requireNonNull(revoked, "revoked"), clock);
    }

    private static Revocations tenantBlind(Predicate<String> revoked) {
        Objects.requireNonNull(revoked, "revoked");
        return new Revocations() {
            @Override
            public boolean isRevoked(String tid, String id) {
                return revoked.test(id);
            }

            @Override
            public boolean isSessionClosed(String tid, String sub, Instant authTime, Integer rolesVersion) {
                return false; // tests à un seul tenant, sans comptes
            }
        };
    }

    /**
     * Vérifie un jeton et renvoie ses revendications.
     *
     * @throws InvalidTokenException pour toute cause d'échec
     */
    public AccessTokenClaims verify(String token) {
        try {
            // 1. Format (en-tête contrôlé avant tout décodage).
            byte[] footerBytes = PasetoV4Public.unverifiedFooter(token);
            // 2. Identifiant de clé PASERK (champ kid du pied) : seulement pour choisir une clé connue.
            Footer footer = Footer.parse(footerBytes);
            Optional<PublicKey> key = keys.apply(footer.paserkId());
            if (key == null || key.isEmpty()) {
                throw new InvalidTokenException();
            }
            // 3. Signature.
            PasetoV4Public.Verified verified = PasetoV4Public.verify(token, IMPLICIT_ASSERTION, key.get());
            AccessTokenClaims claims = AccessTokenClaims.parse(verified.message());
            Instant now = clock.instant();
            // 4. Émetteur.
            if (!issuer.equals(claims.iss())) {
                throw new InvalidTokenException();
            }
            // 5. Audience.
            if (!claims.aud().contains(audience)) {
                throw new InvalidTokenException();
            }
            // 6. Fenêtre de validité, à 30 s près.
            if (claims.nbf() != null && claims.nbf().isAfter(now.plus(CLOCK_SKEW))) {
                throw new InvalidTokenException();
            }
            if (!claims.exp().isAfter(now.minus(CLOCK_SKEW))) {
                throw new InvalidTokenException();
            }
            // 7. Durée de vie.
            if (claims.iat().isAfter(claims.exp()) || claims.iat().isAfter(now.plus(CLOCK_SKEW))
                    || Duration.between(claims.iat(), claims.exp()).compareTo(MAX_LIFETIME) > 0) {
                throw new InvalidTokenException();
            }
            // 8. Révocation.
            if (claims.jti() == null || claims.jti().isBlank() || revoked.isRevoked(claims.tid(), claims.jti())) {
                throw new InvalidTokenException();
            }
            if (claims.fam() != null && revoked.isRevoked(claims.tid(), claims.fam())) {
                throw new InvalidTokenException();
            }
            // 9. Session du compte et version de ses rôles.
            if (revoked.isSessionClosed(claims.tid(), claims.sub(),
                    Objects.requireNonNullElse(claims.authTime(), claims.iat()), claims.rolesVersion())) {
                throw new InvalidTokenException();
            }
            return claims;
        } catch (InvalidTokenException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new InvalidTokenException();
        }
    }
}
