package tn.medimagetrust.iam.rest;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.iam.oauth.OAuthError;
import tn.medimagetrust.iam.oauth.OAuthService;
import tn.medimagetrust.iam.oauth.OAuthSettings;
import tn.medimagetrust.iam.throttle.ClientAddress;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Outils HTTP communs aux ressources d'iam : réponses JSON sans cache, erreurs OAuth, cookies, contrôle d'origine,
 * paramètres de formulaire (chacun au plus une fois, RFC 6749 §3.1), adresse du client.
 */
final class HttpSupport {

    /** Cookie du jeton de rafraîchissement (préfixe {@code __Host-} : Secure, Path=/, sans Domain). */
    static final String REFRESH_COOKIE = "__Host-mit-refresh";

    /** Paramètres permis dans une redirection de {@code /oauth/authorize}, et leur gabarit fixe (UriBuilder). */
    static final Map<String, String> REDIRECT_PARAMS = Map.of("code", "{code}", "error", "{error}", "state", "{state}",
            "iss", "{iss}");

    private HttpSupport() {
    }

    /** JSON avec {@code Cache-Control: no-store} et {@code Pragma: no-cache} (RFC 6749 §5.1). */
    static Response.ResponseBuilder json(int status, String body) {
        return Response.status(status).type(MediaType.APPLICATION_JSON_TYPE.withCharset("UTF-8")).entity(body)
                .header(HttpHeaders.CACHE_CONTROL, "no-store").header("Pragma", "no-cache");
    }

    /** Erreur OAuth : un seul corps par code, aucun détail. */
    static Response error(OAuthError e) {
        Response.ResponseBuilder b = json(e.status(), e.body());
        if (e == OAuthError.INVALID_CLIENT) {
            b.header(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"iam\"");
        }
        return b.build();
    }

    /** Trop d'échecs depuis cette adresse : 429 avec {@code Retry-After} en secondes (arrondi au-dessus). */
    static Response tooManyRequests(Duration retryAfter) {
        long seconds = Math.max(1, (retryAfter.toMillis() + 999) / 1000);
        return json(429, "{\"error\":\"temporarily_unavailable\"}").header("Retry-After", Long.toString(seconds))
                .build();
    }

    /**
     * Seule fonction qui construit une redirection de {@code /oauth/authorize} (succès avec {@code code} et refus avec
     * {@code error}) : 303 vers la {@code redirect_uri} <b>enregistrée</b> du client (valeur de la configuration, rendue
     * par {@code OAuthService} après la comparaison exacte avec la valeur reçue ; jamais la chaîne de la requête). Les
     * paramètres sont ajoutés par {@link UriBuilder#queryParam}, dans l'ordre, sous la forme d'un gabarit fixe par nom
     * ({@link #REDIRECT_PARAMS}) ; les valeurs ne passent que par {@link UriBuilder#buildFromMap}, qui les encode en
     * entier ({@code &}, {@code =}, {@code #}, retour à la ligne, accolades, {@code %} : aucune valeur ne peut ajouter
     * un paramètre ni un fragment, ni être lue comme un gabarit). Nom inconnu : refus. Sans cache ni référent ;
     * {@code Retry-After} (secondes, arrondi au-dessus) pour le ralentissement par adresse.
     */
    static Response authorizeRedirect(String registeredRedirectUri, Map<String, String> params, Duration retryAfter) {
        UriBuilder location = UriBuilder.fromUri(registeredRedirectUri);
        for (String name : params.keySet()) {
            String template = REDIRECT_PARAMS.get(name);
            if (template == null) {
                throw new IllegalArgumentException("paramètre de redirection inconnu");
            }
            location.queryParam(name, template);
        }
        Response.ResponseBuilder b = Response.seeOther(location.buildFromMap(params))
                .header(HttpHeaders.CACHE_CONTROL, "no-store").header("Pragma", "no-cache")
                .header("Referrer-Policy", "no-referrer");
        if (retryAfter != null) {
            b.header("Retry-After", Long.toString(Math.max(1, (retryAfter.toMillis() + 999) / 1000)));
        }
        return b.build();
    }

    /** Service non configuré ou indisponible. */
    static Response unavailable() {
        return error(OAuthError.TEMPORARILY_UNAVAILABLE);
    }

    /** Réponse de jeton (RFC 6749 §5.1) avec les cookies de rafraîchissement et d'empreinte. */
    static Response tokens(OAuthService.Tokens t, OAuthSettings settings, Instant now) {
        long expiresIn = Math.max(0, Duration.between(now, t.access().expiresAt()).getSeconds());
        String body = "{\"access_token\":\"" + t.access().accessToken() + "\",\"token_type\":\"Bearer\","
                + "\"expires_in\":" + expiresIn + "}";
        Response.ResponseBuilder b = json(200, body).cookie(fingerprintCookie(t.access().fingerprintCookie(), settings));
        if (t.refreshToken() != null) {
            long maxAge = Math.max(1, Duration.between(now, t.refreshExpiresAt()).getSeconds());
            b.cookie(refreshCookie(t.refreshToken(), (int) Math.min(Integer.MAX_VALUE, maxAge)));
        }
        return b.build();
    }

    static NewCookie refreshCookie(String value, int maxAge) {
        return new NewCookie.Builder(REFRESH_COOKIE).value(value).path("/").secure(true).httpOnly(true)
                .sameSite(NewCookie.SameSite.STRICT).maxAge(maxAge).build();
    }

    /** Cookie {@code __Secure-Fgp} de core, avec {@code Domain=<domaine>} : il doit atteindre api ({@code api.<domaine>}). */
    static NewCookie fingerprintCookie(String value, OAuthSettings settings) {
        return FingerprintCookie.cookie(value, settings.cookieDomain());
    }

    /** Effacement des deux cookies (déconnexion). */
    static NewCookie[] clearedCookies(OAuthSettings settings) {
        NewCookie refresh = new NewCookie.Builder(REFRESH_COOKIE).value("").path("/").secure(true).httpOnly(true)
                .sameSite(NewCookie.SameSite.STRICT).maxAge(0).build();
        // Même Domain qu'à la pose : sans lui, le navigateur n'effacerait pas le cookie.
        NewCookie fgp = FingerprintCookie.cleared(settings.cookieDomain());
        return new NewCookie[] {refresh, fgp};
    }

    /** Vrai si la requête porte exactement un en-tête {@code Origin}, de la liste blanche (égalité exacte). */
    static boolean originAllowed(HttpHeaders headers, OAuthSettings settings) {
        List<String> origins = headers == null ? null : headers.getRequestHeader("Origin");
        return origins != null && origins.size() == 1 && settings.allowedOrigins().contains(origins.get(0));
    }

    /**
     * Valeur d'un cookie lue dans les en-têtes {@code Cookie} bruts ; vide s'il est absent ou présent plus d'une fois
     * (même règle que le cookie d'empreinte dans le filtre de core).
     */
    static Optional<String> singleCookie(HttpHeaders headers, String name) {
        List<String> raw = headers == null ? null : headers.getRequestHeader(HttpHeaders.COOKIE);
        if (raw == null) {
            return Optional.empty();
        }
        String value = null;
        int count = 0;
        for (String header : raw) {
            if (header == null) {
                continue;
            }
            for (String pair : header.split("[;,]")) {
                int eq = pair.indexOf('=');
                if (eq > 0 && pair.substring(0, eq).trim().equals(name)) {
                    count++;
                    value = pair.substring(eq + 1).trim();
                }
            }
        }
        return count == 1 ? Optional.of(value) : Optional.empty();
    }

    /** Jeton {@code Bearer} de l'en-tête {@code Authorization} (un seul en-tête, un seul jeton), ou null. */
    static String bearer(HttpHeaders headers) {
        List<String> values = headers == null ? null : headers.getRequestHeader(HttpHeaders.AUTHORIZATION);
        if (values == null || values.size() != 1 || values.get(0) == null) {
            return null;
        }
        String v = values.get(0);
        if (v.length() > 7 && v.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String token = v.substring(7);
            return token.matches("[A-Za-z0-9._-]{1,4096}") ? token : null;
        }
        return null;
    }

    /**
     * Valeur unique d'un paramètre de formulaire.
     *
     * @throws IllegalArgumentException paramètre en double (RFC 6749 §3.1 : refus)
     */
    static String param(MultivaluedMap<String, String> form, String name) {
        List<String> values = form == null ? null : form.get(name);
        if (values == null || values.isEmpty()) {
            return null;
        }
        if (values.size() > 1) {
            throw new IllegalArgumentException("Paramètre en double");
        }
        return values.get(0);
    }

    /** Adresse du client : connexion, puis {@code X-Forwarded-For} seulement derrière un mandataire de confiance. */
    static String clientIp(HttpServletRequest request, OAuthSettings settings) {
        if (request == null) {
            return "inconnue";
        }
        List<String> xff = request.getHeaders("X-Forwarded-For") == null ? List.of()
                : Collections.list(request.getHeaders("X-Forwarded-For"));
        return ClientAddress.resolve(request.getRemoteAddr(), xff, settings.trustedProxies());
    }
}
