package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.security.SecurityConfiguration;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Réglages d'iam, lus dans les propriétés système (documentées dans {@code middleware/README.md}). Un seul client
 * est enregistré : la PWA, client public (sans secret, PKCE obligatoire).
 *
 * <ul>
 *   <li>{@value #ISSUER} (partagée avec api) : émetteur des jetons, {@code https://iam.<domaine>} ;</li>
 *   <li>{@value #COOKIE_DOMAIN} : domaine commun à iam et api ({@code <domaine>}), attribut {@code Domain} du cookie
 *       {@code __Secure-Fgp} ; l'hôte de l'émetteur, des {@code redirect_uri} et des origines doit en faire partie ;</li>
 *   <li>{@value #CLIENT_ID} : identifiant du client PWA ;</li>
 *   <li>{@value #REDIRECT_URIS} : liste exacte des {@code redirect_uri} (séparées par des virgules, {@code https},
 *       sans fragment), comparées par égalité stricte ;</li>
 *   <li>{@value #ALLOWED_ORIGINS} : origines permises pour les points d'accès qui lisent un cookie (anti-CSRF) ;</li>
 *   <li>{@value #ACCESS_TTL} : durée des jetons d'accès en secondes (300 par défaut et au plus) ;</li>
 *   <li>{@value #REFRESH_IDLE} et {@value #REFRESH_MAX} : inactivité (900 s) et durée maximale (28 800 s) d'une
 *       famille de rafraîchissement (dossier v2.6 : 15 min et 8 h) ;</li>
 *   <li>{@value #TRUSTED_PROXIES} : mandataires de confiance pour {@code X-Forwarded-For} (vide par défaut).</li>
 * </ul>
 *
 * <p>api ({@code https://api.<domaine>}) et iam ({@code https://iam.<domaine>}) sont deux <b>hôtes distincts</b>
 * (dossier v2.6, §7.1). Le cookie d'empreinte {@code __Secure-Fgp} porte {@code Domain=<domaine>} pour atteindre api ;
 * le cookie de rafraîchissement {@code __Host-mit-refresh} reste sans {@code Domain} : il ne part que vers iam.</p>
 *
 * <p>Réglage absent ou invalide : {@link #load} renvoie vide, et toute opération OAuth est refusée (échec fermé).</p>
 */
public record OAuthSettings(String issuer, String clientId, Set<String> redirectUris, Set<String> allowedOrigins,
                            List<String> audiences, Duration accessTtl, Duration refreshIdle, Duration refreshMax,
                            Set<String> trustedProxies, String totpIssuer, String cookieDomain) {

    public static final String ISSUER = SecurityConfiguration.ISSUER;
    public static final String CLIENT_ID = "medimage.iam.client-id";
    public static final String REDIRECT_URIS = "medimage.iam.redirect-uris";
    public static final String ALLOWED_ORIGINS = "medimage.iam.allowed-origins";
    public static final String ACCESS_TTL = "medimage.iam.access-token-ttl";
    public static final String REFRESH_IDLE = "medimage.iam.refresh-idle";
    public static final String REFRESH_MAX = "medimage.iam.refresh-max";
    public static final String TRUSTED_PROXIES = "medimage.iam.trusted-proxies";
    public static final String COOKIE_DOMAIN = "medimage.iam.cookie-domain";

    /** Audience des jetons pour api (même propriété que celle que lit api). */
    public static final String API_AUDIENCE_PROPERTY = SecurityConfiguration.AUDIENCE;
    /** Audience des points d'accès authentifiés d'iam ({@code /reauth}, {@code /mfa}). */
    public static final String IAM_AUDIENCE = "medimage-iam";
    /** Durée maximale d'un jeton d'accès (dossier v2.6 : 5 min). */
    public static final Duration MAX_ACCESS_TTL = Duration.ofMinutes(5);

    private static final Pattern CLIENT = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final Pattern PROXY = Pattern.compile("[0-9A-Fa-f:.]{2,45}");

    public OAuthSettings {
        redirectUris = Set.copyOf(redirectUris);
        allowedOrigins = Set.copyOf(allowedOrigins);
        audiences = List.copyOf(audiences);
        trustedProxies = Set.copyOf(trustedProxies);
    }

    /**
     * Client enregistré dans la configuration : identifiant et liste exacte de ses {@code redirect_uri}. Seules ces
     * valeurs, côté serveur, servent aux redirections de {@code /oauth/authorize}.
     */
    public record RegisteredClient(String clientId, List<String> redirectUris) {
        public RegisteredClient {
            redirectUris = List.copyOf(redirectUris);
        }

        /**
         * {@code redirect_uri} enregistrée égale, caractère pour caractère, à la valeur reçue (casse, port, chemin,
         * encodage, fragment compris). Rend l'instance de la configuration, jamais la chaîne reçue ; vide sinon.
         */
        public Optional<String> registeredRedirect(String received) {
            for (String registered : redirectUris) {
                if (registered.equals(received)) {
                    return Optional.of(registered);
                }
            }
            return Optional.empty();
        }
    }

    /** Registre des clients : recherche par {@code client_id} (égalité exacte). Un seul client : la PWA. */
    public Optional<RegisteredClient> client(String id) {
        if (!clientId.equals(id)) {
            return Optional.empty();
        }
        return Optional.of(new RegisteredClient(clientId, redirectUris.stream().sorted().toList()));
    }

    /** Lecture des propriétés ; vide (et une ligne de journal) si un réglage manque ou est invalide. */
    public static Optional<OAuthSettings> load(Function<String, String> props) {
        try {
            String cookieDomain = required(props, COOKIE_DOMAIN);
            if (!FingerprintCookie.isValidDomain(cookieDomain)) {
                throw new IllegalArgumentException(COOKIE_DOMAIN);
            }
            String issuer = required(props, ISSUER);
            requireWithin(requireHttps(issuer), cookieDomain, ISSUER);
            String clientId = required(props, CLIENT_ID);
            if (!CLIENT.matcher(clientId).matches()) {
                throw new IllegalArgumentException(CLIENT_ID);
            }
            Set<String> redirects = new LinkedHashSet<>();
            for (String r : list(required(props, REDIRECT_URIS))) {
                URI u = requireHttps(r);
                requireWithin(u, cookieDomain, REDIRECT_URIS);
                if (u.getRawFragment() != null || r.contains("*")) {
                    throw new IllegalArgumentException(REDIRECT_URIS);
                }
                redirects.add(r);
            }
            Set<String> origins = new LinkedHashSet<>();
            for (String o : list(required(props, ALLOWED_ORIGINS))) {
                URI u = requireHttps(o);
                requireWithin(u, cookieDomain, ALLOWED_ORIGINS);
                if (u.getRawPath() != null && !u.getRawPath().isEmpty() || u.getRawQuery() != null) {
                    throw new IllegalArgumentException(ALLOWED_ORIGINS);
                }
                origins.add(o);
            }
            String apiAudience = props.apply(API_AUDIENCE_PROPERTY);
            apiAudience = apiAudience == null || apiAudience.isBlank() ? "medimage-api" : apiAudience.strip();
            Duration access = seconds(props, ACCESS_TTL, MAX_ACCESS_TTL);
            if (access.compareTo(MAX_ACCESS_TTL) > 0 || access.isNegative() || access.isZero()) {
                throw new IllegalArgumentException(ACCESS_TTL);
            }
            Duration idle = seconds(props, REFRESH_IDLE, Duration.ofMinutes(15));
            Duration max = seconds(props, REFRESH_MAX, Duration.ofHours(8));
            if (idle.isNegative() || idle.isZero() || max.compareTo(idle) < 0 || max.compareTo(Duration.ofHours(8)) > 0) {
                throw new IllegalArgumentException(REFRESH_MAX);
            }
            Set<String> proxies = new LinkedHashSet<>();
            String proxyList = props.apply(TRUSTED_PROXIES);
            if (proxyList != null && !proxyList.isBlank()) {
                for (String p : list(proxyList)) {
                    if (!PROXY.matcher(p).matches()) {
                        throw new IllegalArgumentException(TRUSTED_PROXIES);
                    }
                    proxies.add(p);
                }
            }
            return Optional.of(new OAuthSettings(issuer, clientId, redirects, origins,
                    List.of(apiAudience, IAM_AUDIENCE), access, idle, max, proxies, "MedImage-Trust", cookieDomain));
        } catch (IllegalArgumentException e) {
            SafeLog.error("Configuration d'iam incomplète ou invalide ({0}) : toute opération OAuth est refusée",
                    e.getMessage());
            return Optional.empty();
        }
    }

    private static String required(Function<String, String> props, String name) {
        String v = props.apply(name);
        if (v == null || v.isBlank()) {
            throw new IllegalArgumentException(name);
        }
        return v.strip();
    }

    private static List<String> list(String value) {
        List<String> out = new ArrayList<>();
        for (String s : value.split(",")) {
            if (!s.isBlank()) {
                out.add(s.strip());
            }
        }
        return out;
    }

    private static URI requireHttps(String value) {
        URI u;
        try {
            u = URI.create(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("URL invalide");
        }
        if (!"https".equals(u.getScheme()) || u.getHost() == null || u.getRawUserInfo() != null) {
            throw new IllegalArgumentException("URL https requise");
        }
        return u;
    }

    /** L'hôte de {@code u} est {@code domain} ou l'un de ses sous-domaines ; sinon le réglage {@code name} est refusé. */
    private static void requireWithin(URI u, String domain, String name) {
        String host = u.getHost().toLowerCase(java.util.Locale.ROOT);
        if (!host.equals(domain) && !host.endsWith("." + domain)) {
            throw new IllegalArgumentException(name + " hors de " + COOKIE_DOMAIN);
        }
    }

    private static Duration seconds(Function<String, String> props, String name, Duration def) {
        String v = props.apply(name);
        if (v == null || v.isBlank()) {
            return def;
        }
        try {
            return Duration.ofSeconds(Long.parseLong(v.strip()));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(name);
        }
    }
}
