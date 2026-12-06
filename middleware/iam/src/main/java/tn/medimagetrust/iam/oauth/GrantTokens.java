package tn.medimagetrust.iam.oauth;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Codes d'autorisation et jetons de rafraîchissement <b>sans état</b> : tout ce qu'il faut pour les accepter est dans
 * le jeton lui-même, chiffré et authentifié ({@code v4.local}, {@link PasetoGrantTokens}). Le serveur ne garde que
 * leur {@code jti} une fois utilisés, et les familles révoquées, dans la liste partagée ({@code revoked_token}).
 *
 * <p>{@code open…} ne lève jamais d'exception : un jeton mal formé, altéré, chiffré par une clé inconnue ou retirée,
 * présenté avec un autre client ou une autre {@code redirect_uri}, ou d'un autre tenant, donne vide. La date
 * d'expiration n'est <b>pas</b> contrôlée ici : c'est à l'appelant de décider (un code expiré est quand même inscrit
 * comme utilisé).</p>
 */
public interface GrantTokens {

    /**
     * Revendications d'un code d'autorisation.
     *
     * @param tid           tenant du compte (UUID canonique, contrôlé à l'ouverture : {@link Tenant})
     * @param sub           compte
     * @param clientId      client
     * @param redirectUri   {@code redirect_uri} enregistrée
     * @param codeChallenge challenge PKCE {@code S256}
     * @param jti           identifiant unique (usage unique)
     * @param fam           famille que l'échange du code ouvrira (révoquée si le code est rejoué)
     * @param authTime      instant de la connexion
     * @param amr           méthodes d'authentification
     * @param iat           émission
     * @param exp           expiration ({@code iat} + 60 s)
     */
    record Code(String tid, UUID sub, String clientId, String redirectUri, String codeChallenge, String jti,
                String fam, Instant authTime, List<String> amr, Instant iat, Instant exp) {
        public Code {
            Objects.requireNonNull(tid, "tid");
            Objects.requireNonNull(sub, "sub");
            Objects.requireNonNull(clientId, "clientId");
            Objects.requireNonNull(redirectUri, "redirectUri");
            Objects.requireNonNull(codeChallenge, "codeChallenge");
            Objects.requireNonNull(jti, "jti");
            Objects.requireNonNull(fam, "fam");
            Objects.requireNonNull(authTime, "authTime");
            amr = List.copyOf(amr);
            Objects.requireNonNull(iat, "iat");
            Objects.requireNonNull(exp, "exp");
        }
    }

    /**
     * Revendications d'un jeton de rafraîchissement.
     *
     * @param tid      tenant du compte (UUID canonique, contrôlé à l'ouverture : {@link Tenant})
     * @param sub      compte
     * @param clientId client auquel le jeton est lié
     * @param fam      famille (une par connexion)
     * @param jti      identifiant unique (usage unique, rotation)
     * @param authTime instant de la connexion (la famille se ferme 8 h après)
     * @param amr      méthodes d'authentification
     * @param iat      émission
     * @param exp      expiration : 15 min d'inactivité, jamais après la fin de la famille
     */
    record Refresh(String tid, UUID sub, String clientId, String fam, String jti, Instant authTime,
                   List<String> amr, Instant iat, Instant exp) {
        public Refresh {
            Objects.requireNonNull(tid, "tid");
            Objects.requireNonNull(sub, "sub");
            Objects.requireNonNull(clientId, "clientId");
            Objects.requireNonNull(fam, "fam");
            Objects.requireNonNull(jti, "jti");
            Objects.requireNonNull(authTime, "authTime");
            amr = List.copyOf(amr);
            Objects.requireNonNull(iat, "iat");
            Objects.requireNonNull(exp, "exp");
        }
    }

    /** Code chiffré, lié (assertion implicite) à son client et à sa {@code redirect_uri}. */
    String sealCode(Code code);

    /** Code présenté avec ce client et cette {@code redirect_uri} ; vide s'il ne se déchiffre pas avec eux. */
    Optional<Code> openCode(String token, String clientId, String redirectUri);

    /** Jeton de rafraîchissement chiffré. */
    String sealRefresh(Refresh refresh);

    /** Jeton de rafraîchissement présenté ; vide s'il est invalide. */
    Optional<Refresh> openRefresh(String token);
}
