package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.policy.PolicyService;
import tn.medimagetrust.api.policy.TenantParameter;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;

import java.io.InputStream;

/** {@code /api/admin/parametres} : politique de l'établissement (CU09), réglages oui ou non d'une liste fermée. */
@Path("/admin/parametres")
@NoStore
@RolesAllowed(Roles.ADMINISTRATEUR)
public class ParameterResource {

    @Inject
    PolicyService policy;

    /** Ressource gérée par le serveur. */
    public ParameterResource() {
    }

    /** Service donné (tests). */
    ParameterResource(PolicyService policy) {
        this.policy = policy;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    public String listerParametres(@Context SecurityContext sc) {
        JsonArrayBuilder out = Json.createArrayBuilder();
        policy.values(Requests.principal(sc)).forEach((parameter, value) -> out.add(json(parameter, value)));
        return out.build().toString();
    }

    /** {@code {"valeur":"oui"}} ou {@code {"valeur":"non"}}, rien d'autre. */
    @PUT
    @Path("/{cle}")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public String modifierParametre(@Context SecurityContext sc, @PathParam("cle") String key, InputStream body) {
        boolean value = switch (Requests.onlyString(body, "valeur")) {
            case "oui" -> true;
            case "non" -> false;
            default -> throw new BadRequestException();
        };
        TenantParameter parameter = TenantParameter.of(key).orElseThrow(NotFoundException::new);
        return json(parameter, policy.set(Requests.principal(sc), parameter, value)).build().toString();
    }

    private static JsonObjectBuilder json(TenantParameter parameter, boolean value) {
        return Json.createObjectBuilder().add("cle", parameter.code()).add("valeur", value ? "oui" : "non")
                .add("description", parameter.description());
    }
}
