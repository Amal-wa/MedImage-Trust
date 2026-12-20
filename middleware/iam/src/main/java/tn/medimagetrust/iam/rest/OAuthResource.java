package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.PermitAll;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.oauth.OAuthError;
import tn.medimagetrust.iam.oauth.OAuthService;
import tn.medimagetrust.iam.oauth.RefusalLog;
import tn.medimagetrust.iam.oauth.RefusalReason;

import java.time.Clock;
import java.util.Optional;

/**
 * Points d'accès OAuth 2.1 d'iam (publics : l'identification se fait ici). Erreurs RFC 6749 sans détail ; réponses
 * jamais mises en cache.
 *
 * <ul>
 *   <li>{@code POST /oauth/authorize} : {@code tenant} (identifiant du tenant, obligatoire ; absent, inconnu ou
 *       suspendu : même refus générique qu'un mauvais mot de passe), identifiant, mot de passe (en clair sous TLS),
 *       code TOTP (ou code de secours), {@code client_id}, {@code redirect_uri}, {@code state}, {@code code_challenge},
 *       {@code code_challenge_method=S256} ; 303 vers la {@code redirect_uri} avec le code. Refus (identification,
 *       paramètre, ralentissement, indisponibilité) : 303 vers la même {@code redirect_uri} avec {@code error},
 *       {@code state} et {@code iss} si le client et la {@code redirect_uri} sont enregistrés (RFC 6749 §4.1.2.1) ;
 *       sinon erreur JSON, sans redirection. Paramètre en double : erreur JSON, avant toute vérification.</li>
 *   <li>{@code POST /oauth/token} : {@code authorization_code} (PKCE) ou {@code refresh_token} (cookie
 *       {@code __Host-mit-refresh}, en-tête {@code Origin} de la liste blanche) ; tout autre {@code grant_type}
 *       est refusé.</li>
 *   <li>{@code POST /oauth/revoke} (RFC 7009) : révoque le jeton d'accès présenté et la famille de rafraîchissement,
 *       efface les cookies ; {@code Origin} exigée.</li>
 * </ul>
 */
@Path("/oauth")
@PermitAll
public class OAuthResource {

    @Inject
    IamComponents components;

    private final Clock clock;

    /** Ressource CDI. */
    public OAuthResource() {
        this.clock = Clock.systemUTC();
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public OAuthResource(IamComponents components, Clock clock) {
        this.components = components;
        this.clock = clock;
    }

    @POST
    @Path("/authorize")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response authorize(MultivaluedMap<String, String> form, @Context HttpServletRequest request) {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        OAuthService.AuthorizeRequest r;
        try {
            r = new OAuthService.AuthorizeRequest(HttpSupport.param(form, "response_type"),
                    HttpSupport.param(form, "client_id"), HttpSupport.param(form, "redirect_uri"),
                    HttpSupport.param(form, "state"), HttpSupport.param(form, "code_challenge"),
                    HttpSupport.param(form, "code_challenge_method"), HttpSupport.param(form, "tenant"),
                    HttpSupport.param(form, "username"),
                    HttpSupport.param(form, "password"), HttpSupport.param(form, "totp"),
                    HttpSupport.param(form, "recovery_code"));
        } catch (IllegalArgumentException e) {
            // Paramètre en double : refusé avant toute vérification, raison écrite côté serveur seulement.
            s.get().oauth().refusals().refused(RefusalLog.Endpoint.AUTHORIZE, RefusalReason.BAD_REQUEST, null, null,
                    null, null, HttpSupport.clientIp(request, s.get().settings()));
            return HttpSupport.error(OAuthError.INVALID_REQUEST);
        }
        try {
            return switch (s.get().oauth().authorize(r, HttpSupport.clientIp(request, s.get().settings()))) {
                // Succès et refus : même fonction, redirect_uri enregistrée, paramètres encodés par UriBuilder.
                case OAuthService.AuthorizeResult.Redirect ok ->
                        HttpSupport.authorizeRedirect(ok.registeredRedirectUri(), ok.params(), null);
                case OAuthService.AuthorizeResult.ErrorRedirect e ->
                        HttpSupport.authorizeRedirect(e.registeredRedirectUri(), e.params(), e.retryAfter());
                case OAuthService.AuthorizeResult.Error e -> HttpSupport.error(e.error());
                case OAuthService.AuthorizeResult.Throttled t -> HttpSupport.tooManyRequests(t.retryAfter());
            };
        } catch (RuntimeException e) {
            return HttpSupport.unavailable();
        }
    }

    @POST
    @Path("/token")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response token(MultivaluedMap<String, String> form, @Context HttpHeaders headers,
                          @Context HttpServletRequest request) {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        String clientIp = HttpSupport.clientIp(request, s.get().settings());
        RefusalLog refusals = s.get().oauth().refusals();
        try {
            String grant = HttpSupport.param(form, "grant_type");
            String clientId = HttpSupport.param(form, "client_id");
            OAuthService.TokenResult result;
            if ("authorization_code".equals(grant)) {
                result = s.get().oauth().exchange(clientId, HttpSupport.param(form, "code"),
                        HttpSupport.param(form, "redirect_uri"), HttpSupport.param(form, "code_verifier"), clientIp);
            } else if ("refresh_token".equals(grant)) {
                if (!HttpSupport.originAllowed(headers, s.get().settings())) {
                    refusals.refused(RefusalLog.Endpoint.TOKEN, RefusalReason.FORBIDDEN_ORIGIN, null, null, null, null,
                            clientIp);
                    return HttpSupport.error(OAuthError.FORBIDDEN_ORIGIN);
                }
                if (form != null && form.containsKey("refresh_token")) {
                    refusals.refused(RefusalLog.Endpoint.TOKEN, RefusalReason.BAD_GRANT_TYPE, null, null, null, null,
                            clientIp);
                    return HttpSupport.error(OAuthError.INVALID_REQUEST); // jeton de rafraîchissement : cookie seul
                }
                result = s.get().oauth().refresh(clientId, HttpSupport.refreshCookie(headers), clientIp);
            } else {
                refusals.refused(RefusalLog.Endpoint.TOKEN, RefusalReason.BAD_GRANT_TYPE, null, null, null, null,
                        clientIp);
                return HttpSupport.error(grant == null ? OAuthError.INVALID_REQUEST
                        : OAuthError.UNSUPPORTED_GRANT_TYPE);
            }
            return switch (result) {
                case OAuthService.TokenResult.Issued i -> HttpSupport.tokens(i.tokens(), s.get().settings(),
                        clock.instant());
                case OAuthService.TokenResult.Error e -> HttpSupport.error(e.error());
                case OAuthService.TokenResult.Throttled t -> HttpSupport.tooManyRequests(t.retryAfter());
            };
        } catch (IllegalArgumentException e) {
            refusals.refused(RefusalLog.Endpoint.TOKEN, RefusalReason.BAD_REQUEST, null, null, null, null, clientIp);
            return HttpSupport.error(OAuthError.INVALID_REQUEST);
        } catch (RuntimeException e) {
            return HttpSupport.unavailable();
        }
    }

    /** {@code /oauth/token} sans requête servlet (tests sans serveur) : adresse inconnue dans le journal des refus. */
    public Response token(MultivaluedMap<String, String> form, HttpHeaders headers) {
        return token(form, headers, null);
    }

    @POST
    @Path("/revoke")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response revoke(MultivaluedMap<String, String> form, @Context HttpHeaders headers) {
        return logout(components, headers);
    }

    /** Révocation et déconnexion : même traitement ({@code /oauth/revoke} et {@code /logout}). */
    static Response logout(IamComponents components, HttpHeaders headers) {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        if (!HttpSupport.originAllowed(headers, s.get().settings())) {
            return HttpSupport.error(OAuthError.FORBIDDEN_ORIGIN);
        }
        boolean ok = s.get().oauth().revoke(HttpSupport.bearer(headers),
                HttpSupport.singleCookie(headers, HttpSupport.REFRESH_COOKIE).orElse(null));
        if (!ok) {
            return HttpSupport.unavailable();
        }
        return HttpSupport.json(200, "{}").cookie(HttpSupport.clearedCookies(s.get().settings())).build();
    }
}
