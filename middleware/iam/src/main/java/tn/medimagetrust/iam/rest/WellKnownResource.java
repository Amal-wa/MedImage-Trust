package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.PermitAll;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.common.token.JwkSet;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.keys.KeySchedule;

import java.time.Clock;
import java.util.Optional;

/**
 * Documents publics d'iam.
 *
 * <ul>
 *   <li>{@code GET /.well-known/jwks.json} : clés publiques publiées ({@link KeySchedule} : courante, suivante
 *       annoncée, précédentes encore valides), par {@link JwkSet} de core, sans aucune partie privée ;
 *       {@code Cache-Control: public, max-age=300}.</li>
 *   <li>{@code GET /.well-known/oauth-authorization-server} (RFC 8414) : seulement ce qui est réellement pris en
 *       charge.</li>
 * </ul>
 */
@Path("/.well-known")
@PermitAll
public class WellKnownResource {

    @Inject
    IamComponents components;

    private final Clock clock;

    /** Ressource CDI. */
    public WellKnownResource() {
        this.clock = Clock.systemUTC();
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public WellKnownResource(IamComponents components, Clock clock) {
        this.components = components;
        this.clock = clock;
    }

    @GET
    @Path("/jwks.json")
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response jwks() {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        try {
            String body = JwkSet.of(s.get().keys().published(clock.instant())).toJson();
            return Response.ok(body, MediaType.APPLICATION_JSON_TYPE.withCharset("UTF-8"))
                    .header(HttpHeaders.CACHE_CONTROL,
                            "public, max-age=" + KeySchedule.PUBLICATION_LEAD.toSeconds()).build();
        } catch (RuntimeException e) {
            return HttpSupport.unavailable();
        }
    }

    @GET
    @Path("/oauth-authorization-server")
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response metadata() {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        String issuer = s.get().settings().issuer();
        String body = Json.createObjectBuilder()
                .add("issuer", issuer)
                .add("authorization_endpoint", issuer + "/oauth/authorize")
                .add("token_endpoint", issuer + "/oauth/token")
                .add("revocation_endpoint", issuer + "/oauth/revoke")
                .add("jwks_uri", issuer + "/.well-known/jwks.json")
                .add("response_types_supported", Json.createArrayBuilder().add("code"))
                .add("grant_types_supported", Json.createArrayBuilder().add("authorization_code").add("refresh_token"))
                .add("code_challenge_methods_supported", Json.createArrayBuilder().add("S256"))
                .add("token_endpoint_auth_methods_supported", Json.createArrayBuilder().add("none"))
                .add("revocation_endpoint_auth_methods_supported", Json.createArrayBuilder().add("none"))
                .add("authorization_response_iss_parameter_supported", true)
                .build().toString();
        return Response.ok(body, MediaType.APPLICATION_JSON_TYPE.withCharset("UTF-8"))
                .header(HttpHeaders.CACHE_CONTROL, "public, max-age=3600").build();
    }
}
