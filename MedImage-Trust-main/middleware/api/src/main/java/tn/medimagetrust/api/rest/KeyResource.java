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
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.SigningKeyRow;
import tn.medimagetrust.api.keys.KeyRegistryService;
import tn.medimagetrust.api.keys.RevocationReason;
import tn.medimagetrust.common.error.Problem;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;

import java.io.InputStream;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * {@code /api/cles} : registre des clés publiques de l'établissement (CU17). Seulement des clés publiques en sortie, et
 * aucune clé en entrée : le serveur tire lui-même chaque nouvelle clé.
 */
@Path("/cles")
@NoStore
@RolesAllowed(Roles.RESPONSABLE_SECURITE)
public class KeyResource {

    /** Délai conseillé après trop de nouvelles clés : la limite porte sur 24 h. */
    private static final int LIMIT_RETRY_SECONDS = 3_600;

    @Inject
    KeyRegistryService registry;

    /** Ressource gérée par le serveur. */
    public KeyResource() {
    }

    /** Service donné (tests). */
    KeyResource(KeyRegistryService registry) {
        this.registry = registry;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    public String listerCles(@Context SecurityContext sc) {
        KeyRegistryService.Registry keys = registry.list(Requests.principal(sc));
        JsonArrayBuilder out = Json.createArrayBuilder();
        keys.keys().forEach(key -> out.add(json(keys.label(), key)));
        return out.build().toString();
    }

    /** Première clé, ou clé suivante après la révocation du kid actif. Sans corps. */
    @POST
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public Response creerCle(@Context SecurityContext sc) {
        MedImagePrincipal who = Requests.principal(sc);
        return refused(() -> created(registry.create(who, Optional.empty())));
    }

    /** Rotation : nouvelle clé à la place du kid actif. Sans corps. */
    @POST
    @Path("/{kid}/renouvellement")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public Response renouvelerCle(@Context SecurityContext sc, @PathParam("kid") String kid) {
        MedImagePrincipal who = Requests.principal(sc);
        int replaced = Requests.kid(kid);
        if (!registry.known(who, replaced)) {
            throw new NotFoundException();
        }
        return refused(() -> created(registry.create(who, Optional.of(replaced))));
    }

    /** {@code {"motif":"compromission"}}, rien d'autre : la date vient de la base. */
    @POST
    @Path("/{kid}/revocation")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public Response revoquerCle(@Context SecurityContext sc, @PathParam("kid") String kid, InputStream body) {
        RevocationReason reason = RevocationReason.of(Requests.onlyString(body, "motif"))
                .orElseThrow(BadRequestException::new);
        int revoked = Requests.kid(kid);
        MedImagePrincipal who = Requests.principal(sc);
        return refused(() -> {
            if (!registry.revoke(who, revoked, reason)) {
                throw new NotFoundException();
            }
            return Response.ok(result(revoked)).build();
        });
    }

    private static Response refused(Supplier<Response> change) {
        try {
            return change.get();
        } catch (KeyRegistryService.KeyConflictException e) {
            return Problems.builder(409, Problem.ABOUT_BLANK).build();
        } catch (KeyRegistryService.KeyLimitException e) {
            return Problems.builder(429, Problem.ABOUT_BLANK).header(HttpHeaders.RETRY_AFTER, LIMIT_RETRY_SECONDS).build();
        }
    }

    private static Response created(int kid) {
        return Response.status(Response.Status.CREATED).entity(result(kid)).build();
    }

    private static String result(int kid) {
        return Json.createObjectBuilder().add("kid", kid).build().toString();
    }

    private static JsonObjectBuilder json(String label, SigningKeyRow key) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("kid", key.kid).add("etablissement", label)
                .add("usage", key.usage)
                .add("clePublique", Base64.getUrlEncoder().withoutPadding().encodeToString(key.publicKey))
                .add("valideDu", key.validFrom.toString())
                .add("statut", key.revokedAt != null ? "revoquee" : key.validTo != null ? "remplacee" : "active");
        if (key.validTo != null) {
            out.add("valideAu", key.validTo.toString());
        }
        if (key.revokedAt != null) {
            out.add("revoqueeLe", key.revokedAt.toString()).add("motif", key.revocationReason);
        }
        return out;
    }
}
