package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonValue;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.common.error.Problem;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.account.AccountService;

import java.io.InputStream;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Comptes de l'établissement (CU09), pour l'administrateur seulement. Contrat : {@code frontend/openapi/medimage.yaml},
 * chemins servis par l'hôte iam.
 *
 * <p>Tout autre rôle, un compte d'un autre établissement, un compte de service ou un identifiant mal formé : même 404. Une
 * écriture exige une authentification de moins de 5 minutes. Le code d'activation n'est rendu qu'une fois, jamais journalisé
 * ni mis en cache.</p>
 *
 * <p>Les droits ne dépendent d'aucune valeur du client : rôle du jeton et ré-authentification (filtres), puis administrateur
 * relu en base ({@link #run}), toujours et avant de lire le corps, l'identifiant du chemin ou les paramètres.</p>
 */
@Path("/admin/comptes")
@AdminOnly
@RolesAllowed(Roles.ADMINISTRATEUR)
public class AccountResource {

    private static final int MAX_BODY = 1024;
    private static final int DEFAULT_SIZE = 50;
    private static final Pattern SIZE = Pattern.compile("[1-9][0-9]?|100");

    @Inject
    IamComponents components;

    /** Ressource CDI. */
    public AccountResource() {
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public AccountResource(IamComponents components) {
        this.components = components;
    }

    /** Opération sur les comptes : vide si le compte est introuvable. */
    @FunctionalInterface
    private interface Operation {
        Optional<Response> run(AccountService accounts, UUID tenant, UUID admin, String clientIp)
                throws AccountService.RefusedException;
    }

    /** Page de comptes : {@code curseur} (identifiant du dernier compte lu) et {@code taille} (1 à 100, 50 par défaut). */
    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    public Response listerComptes(@Context SecurityContext security, @QueryParam("curseur") String cursor,
                                  @QueryParam("taille") String size) {
        return run(security, null, (accounts, tenant, admin, clientIp) -> {
            if (!AccountService.validCursor(cursor) || size != null && !SIZE.matcher(size).matches()) {
                throw new IllegalArgumentException("Page invalide");
            }
            return accounts.list(tenant, admin, cursor == null ? "" : cursor,
                    size == null ? DEFAULT_SIZE : Integer.parseInt(size)).map(page -> {
                        JsonArrayBuilder rows = Json.createArrayBuilder();
                        page.accounts().forEach(a -> rows.add(json(a)));
                        JsonObjectBuilder out = Json.createObjectBuilder().add("comptes", rows);
                        if (page.next() != null) {
                            out.add("suivant", page.next());
                        }
                        return ok(200, out);
                    });
        });
    }

    /** {@code {"identifiant":"…","roles":["…"],"etab":"…"}} : compte à activer, et son code. {@code etab} : facultatif. */
    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public Response creerCompte(@Context SecurityContext security, @Context HttpServletRequest request,
                                InputStream body) {
        return run(security, request, (accounts, tenant, admin, clientIp) -> {
            JsonObject o = Bodies.json(body, MAX_BODY, Set.of("identifiant", "roles", "etab"));
            return accounts.create(tenant, admin, StrictJson.string(o, "identifiant"), StrictJson.stringList(o, "roles"),
                            o.containsKey("etab") ? StrictJson.string(o, "etab") : null, clientIp)
                    .map(issued -> ok(201, json(issued)));
        });
    }

    /** {@code {"roles":["…"],"actif":true}} : l'un ou l'autre, ou les deux. */
    @PATCH
    @Path("/{compteId}")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public Response modifierCompte(@Context SecurityContext security, @PathParam("compteId") String accountId,
                                   InputStream body) {
        return on(security, null, accountId, (accounts, tenant, admin, id, clientIp) -> {
            JsonObject o = Bodies.json(body, MAX_BODY, Set.of("roles", "actif"));
            if (o.isEmpty()) {
                throw new IllegalArgumentException("Aucun changement demandé");
            }
            JsonValue active = o.get("actif");
            if (active != null && active != JsonValue.TRUE && active != JsonValue.FALSE) {
                throw new IllegalArgumentException("Champ invalide");
            }
            List<String> roles = o.containsKey("roles") ? StrictJson.stringList(o, "roles") : null;
            return accounts.update(tenant, admin, id, roles, active == null ? null : active == JsonValue.TRUE)
                    .map(a -> ok(200, json(a)));
        });
    }

    /** Nouveau code d'un compte qui attend son activation. */
    @POST
    @Path("/{compteId}/activation")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public Response renouvelerCode(@Context SecurityContext security, @Context HttpServletRequest request,
                                   @PathParam("compteId") String accountId) {
        return on(security, request, accountId, (accounts, tenant, admin, id, clientIp) ->
                accounts.renewCode(tenant, admin, id, clientIp).map(issued -> ok(200, json(issued))));
    }

    /** Second facteur réinitialisé, et code d'activation. */
    @POST
    @Path("/{compteId}/second-facteur")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public Response reinitialiserSecondFacteur(@Context SecurityContext security, @Context HttpServletRequest request,
                                               @PathParam("compteId") String accountId) {
        return on(security, request, accountId, (accounts, tenant, admin, id, clientIp) ->
                accounts.resetSecondFactor(tenant, admin, id, clientIp).map(issued -> ok(200, json(issued))));
    }

    /** Mot de passe oublié : même compte, mot de passe et second facteur à choisir de nouveau, et code d'activation. */
    @POST
    @Path("/{compteId}/mot-de-passe")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public Response reinitialiserMotDePasse(@Context SecurityContext security, @Context HttpServletRequest request,
                                            @PathParam("compteId") String accountId) {
        return on(security, request, accountId, (accounts, tenant, admin, id, clientIp) ->
                accounts.resetPassword(tenant, admin, id, clientIp).map(issued -> ok(200, json(issued))));
    }

    /** Opération sur un compte désigné par le chemin. */
    @FunctionalInterface
    private interface TargetOperation {
        Optional<Response> run(AccountService accounts, UUID tenant, UUID admin, UUID id, String clientIp)
                throws AccountService.RefusedException;
    }

    private Response on(SecurityContext security, HttpServletRequest request, String accountId,
                        TargetOperation operation) {
        return run(security, request, (accounts, tenant, admin, clientIp) -> {
            Optional<UUID> id = Bodies.uuid(accountId);
            return id.isEmpty() ? Optional.empty() : operation.run(accounts, tenant, admin, id.get(), clientIp);
        });
    }

    /** @param request appel, pour l'adresse de l'administrateur ; null si l'opération n'émet pas de code */
    private Response run(SecurityContext security, HttpServletRequest request, Operation operation) {
        Optional<IamComponents.Services> services = components.services();
        if (services.isEmpty()) {
            return Problems.response(503);
        }
        if (security == null || !(security.getUserPrincipal() instanceof MedImagePrincipal principal)) {
            return Problems.unauthorized("Bearer");
        }
        Optional<UUID> admin = Bodies.uuid(principal.sub());
        if (admin.isEmpty()) {
            return Problems.response(404);
        }
        AccountService accounts = services.get().accounts();
        try {
            if (!accounts.isAdministrator(principal.tid(), admin.get())) {
                return Problems.response(404); // avant toute lecture de la requête ; relu ensuite par l'opération elle-même
            }
            return operation.run(accounts, principal.tid(), admin.get(),
                            HttpSupport.clientIp(request, services.get().settings()))
                    .orElseGet(() -> Problems.response(404));
        } catch (AccountService.RefusedException e) {
            return Problems.builder(409, switch (e.refusal()) {
                case LOGIN_TAKEN -> Problems.LOGIN_TAKEN;
                case ROLES -> Problems.ROLE_COMBINATION_FORBIDDEN;
                case OWN_ACCOUNT -> Problems.OWN_ACCOUNT;
                case STATE -> Problem.ABOUT_BLANK;
            }).build();
        } catch (IllegalArgumentException e) {
            return Problems.response(400);
        } catch (RuntimeException e) {
            Bodies.logFailure("Comptes", e);
            return Problems.response(503); // base ou journal indisponible : rien n'est changé
        }
    }

    private static Response ok(int status, JsonObjectBuilder body) {
        return HttpSupport.json(status, body.build().toString()).build();
    }

    private static JsonObjectBuilder json(AccountService.View a) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", a.id().toString()).add("identifiant", a.login())
                .add("roles", Json.createArrayBuilder(a.roles())).add("etab", a.etab())
                .add("actif", a.state() != AccountService.State.DISABLED).add("etat", a.state().code());
        if (a.codeExpiresAt() != null) {
            out.add("codeExpireLe", a.codeExpiresAt().toString());
        }
        return out;
    }

    private static JsonObjectBuilder json(AccountService.Issued issued) {
        return Json.createObjectBuilder().add("compte", json(issued.account())).add("codeActivation", issued.code())
                .add("expireLe", issued.account().codeExpiresAt().toString());
    }
}
