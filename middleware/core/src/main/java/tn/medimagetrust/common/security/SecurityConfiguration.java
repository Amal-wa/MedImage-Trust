package tn.medimagetrust.common.security;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.event.Startup;
import tn.medimagetrust.common.log.SafeLog;

import java.net.URI;
import java.util.Objects;
import java.util.Optional;

/**
 * Configuration de la vérification des jetons, lue dans les propriétés système (posées par les fichiers
 * {@code .properties} de dev et de prod) :
 *
 * <ul>
 *   <li>{@value #JWKS_URL} : URL HTTPS du jeu de clés publiques d'iam ;</li>
 *   <li>{@value #ISSUER} : émetteur attendu ({@code iss}) ;</li>
 *   <li>{@value #AUDIENCE} : audience attendue ({@code aud}), {@code medimage-api} pour api.</li>
 * </ul>
 *
 * Si l'une manque ou est invalide au démarrage, l'application refuse toute requête authentifiée et le signale
 * <b>une seule fois</b> dans le journal. Les points d'accès {@code @PermitAll} restent accessibles.
 */
@ApplicationScoped
public class SecurityConfiguration {

    /** URL du jeu de clés d'iam. */
    public static final String JWKS_URL = "medimage.iam.jwks-url";

    /** Émetteur attendu. */
    public static final String ISSUER = "medimage.iam.issuer";

    /** Audience attendue. */
    public static final String AUDIENCE = "medimage.token.audience";

    /** Réglages complets. */
    public record Settings(String issuer, String audience, PublicKeyResolver keys) {
        public Settings {
            Objects.requireNonNull(keys, "keys");
            if (issuer == null || issuer.isBlank() || audience == null || audience.isBlank()) {
                throw new IllegalArgumentException("Émetteur et audience requis");
            }
        }
    }

    private volatile boolean loaded;
    private volatile Settings settings;

    /** Bean CDI : propriétés système lues au démarrage. */
    public SecurityConfiguration() {
    }

    private SecurityConfiguration(Settings settings) {
        this.settings = settings;
        this.loaded = true;
    }

    /** Configuration fixe (tests, outils). */
    public static SecurityConfiguration of(String issuer, String audience, PublicKeyResolver keys) {
        return new SecurityConfiguration(new Settings(issuer, audience, keys));
    }

    /** Configuration absente : toute requête authentifiée est refusée. */
    public static SecurityConfiguration missing() {
        return new SecurityConfiguration(null);
    }

    /** Lecture au démarrage de l'application, pour signaler tout de suite une configuration incomplète. */
    void onStartup(@Observes Startup event) {
        settings();
    }

    /** Réglages, ou vide si la configuration est incomplète (refus de toute requête authentifiée). */
    public Optional<Settings> settings() {
        if (!loaded) {
            synchronized (this) {
                if (!loaded) {
                    settings = load();
                    loaded = true;
                }
            }
        }
        return Optional.ofNullable(settings);
    }

    private static Settings load() {
        String url = System.getProperty(JWKS_URL);
        String issuer = System.getProperty(ISSUER);
        String audience = System.getProperty(AUDIENCE);
        if (blank(url) || blank(issuer) || blank(audience)) {
            SafeLog.error("Configuration de sécurité incomplète : propriétés {0}, {1} et {2} requises ; "
                    + "toute requête authentifiée sera refusée", JWKS_URL, ISSUER, AUDIENCE);
            return null;
        }
        try {
            return new Settings(issuer.strip(), audience.strip(), new JwksKeyResolver(URI.create(url.strip())));
        } catch (IllegalArgumentException e) {
            SafeLog.error("Configuration de sécurité invalide : {0} doit être une URL https ; "
                    + "toute requête authentifiée sera refusée", JWKS_URL);
            return null;
        }
    }

    private static boolean blank(String value) {
        return value == null || value.isBlank();
    }
}
