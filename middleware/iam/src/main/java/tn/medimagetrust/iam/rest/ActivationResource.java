package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.PermitAll;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.account.ActivationService;
import tn.medimagetrust.iam.oauth.OAuthError;
import tn.medimagetrust.iam.oauth.RefusalLog;
import tn.medimagetrust.iam.oauth.RefusalReason;

import java.io.InputStream;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.BiFunction;

/**
 * Activation d'un compte par son titulaire, sans session ({@link ActivationService}). {@code Origin} de la PWA exigée. Un seul
 * refus pour toutes les causes ; secret TOTP et codes de secours rendus une fois, jamais journalisés ni mis en cache. Aucun
 * cookie ni jeton : le titulaire se connecte ensuite.
 */
@Path("/activation")
@PermitAll
public class ActivationResource {

    /** Mot de passe borné à 1024 caractères par la politique : jusqu'à 6 octets chacun en JSON. */
    private static final int MAX_BODY = 8 * 1024;
    private static final Set<String> CLAIM = Set.of("tenant", "identifiant", "code");
    private static final Set<String> COMPLETION = Set.of("tenant", "identifiant", "code", "motDePasse", "totp");

    @Inject
    IamComponents components;

    /** Ressource CDI. */
    public ActivationResource() {
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public ActivationResource(IamComponents components) {
        this.components = components;
    }

    /** {@code {"tenant":"…","identifiant":"…","code":"…"}} : secret TOTP à enrôler. */
    @POST
    @Path("/debut")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response commencerActivation(@Context HttpHeaders headers, @Context HttpServletRequest request,
                                        InputStream body) {
        return run(headers, request, body, CLAIM, (service, call) -> service.begin(call.claim()));
    }

    /** Mêmes champs, {@code motDePasse} et {@code totp} : compte activé, codes de secours. */
    @POST
    @Path("/fin")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response terminerActivation(@Context HttpHeaders headers, @Context HttpServletRequest request,
                                       InputStream body) {
        return run(headers, request, body, COMPLETION, (service, call) -> service.complete(call.claim(),
                StrictJson.string(call.body(), "motDePasse"), StrictJson.string(call.body(), "totp")));
    }

    private record Call(ActivationService.Claim claim, JsonObject body) {
    }

    private Response run(HttpHeaders headers, HttpServletRequest request, InputStream body, Set<String> fields,
                         BiFunction<ActivationService, Call, ActivationService.Result> step) {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        ActivationService service = s.get().activation();
        String clientIp = HttpSupport.clientIp(request, s.get().settings());
        if (!HttpSupport.originAllowed(headers, s.get().settings())) {
            service.refusals().refused(RefusalLog.Endpoint.ACTIVATION, RefusalReason.FORBIDDEN_ORIGIN, null, null, null,
                    null, clientIp);
            return HttpSupport.error(OAuthError.FORBIDDEN_ORIGIN);
        }
        try {
            JsonObject o = Bodies.json(body, MAX_BODY, fields);
            return response(step.apply(service, new Call(new ActivationService.Claim(StrictJson.string(o, "tenant"),
                    StrictJson.string(o, "identifiant"), StrictJson.string(o, "code"),
                    clientIp, HttpSupport.singleCookie(headers, HttpSupport.REFRESH_COOKIE).orElse(null)), o)));
        } catch (IllegalArgumentException e) {
            return HttpSupport.error(OAuthError.INVALID_REQUEST);
        } catch (RuntimeException e) {
            Bodies.logFailure("Activation", e);
            return HttpSupport.unavailable();
        }
    }

    private static Response response(ActivationService.Result result) {
        return switch (result) {
            case ActivationService.Result.Started r -> HttpSupport.json(200, Json.createObjectBuilder()
                    .add("otpauthUri", r.otpauthUri())
                    .add("motDePasse", r.newPassword() ? "nouveau" : "actuel").build().toString()).build();
            case ActivationService.Result.Completed r -> HttpSupport.json(200, Json.createObjectBuilder()
                    .add("codesSecours", Json.createArrayBuilder(r.recoveryCodes())).build().toString()).build();
            case ActivationService.Result.Refused r -> HttpSupport.error(OAuthError.ACCESS_DENIED);
            case ActivationService.Result.PasswordRefused r -> HttpSupport.json(422, "{\"error\":\"mot_de_passe_refuse\","
                    + "\"motif\":\"" + r.refusal().name().toLowerCase(Locale.ROOT) + "\"}").build();
            case ActivationService.Result.TotpRefused r -> HttpSupport.json(422, "{\"error\":\"totp_refuse\"}").build();
            case ActivationService.Result.Throttled r -> HttpSupport.tooManyRequests(r.retryAfter());
            case ActivationService.Result.Unavailable r -> HttpSupport.unavailable();
        };
    }
}
