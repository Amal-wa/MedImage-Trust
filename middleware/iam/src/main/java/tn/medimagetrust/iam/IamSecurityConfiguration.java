package tn.medimagetrust.iam;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import jakarta.inject.Inject;
import jakarta.interceptor.Interceptor;
import tn.medimagetrust.common.security.SecurityConfiguration;
import tn.medimagetrust.iam.oauth.OAuthSettings;

import java.time.Clock;
import java.util.Optional;

/**
 * Configuration du filtre d'authentification de core <b>dans iam</b> : iam vérifie les jetons qu'il a émis avec ses
 * propres clés publiées (pas de lecture de son {@code jwks.json} par HTTPS), et n'accepte que l'audience
 * {@value OAuthSettings#IAM_AUDIENCE} (les jetons portent {@code medimage-api} et {@code medimage-iam}). Remplace,
 * dans iam seulement, la configuration de core lue dans les propriétés système (communes aux deux WAR).
 *
 * <p>Configuration d'iam incomplète : vide, et toute requête authentifiée est refusée (échec fermé).</p>
 */
@Alternative
@Priority(Interceptor.Priority.APPLICATION)
@ApplicationScoped
public class IamSecurityConfiguration extends SecurityConfiguration {

    @Inject
    IamComponents components;

    @Override
    public Optional<Settings> settings() {
        if (components == null) {
            return Optional.empty();
        }
        Clock clock = Clock.systemUTC();
        return components.services().map(s -> new Settings(s.settings().issuer(), OAuthSettings.IAM_AUDIENCE,
                paserkId -> s.keys().find(paserkId, clock.instant())));
    }
}
