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
import tn.medimagetrust.common.limit.ImportQuota;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;

import java.io.InputStream;
import java.util.Arrays;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** {@code /api/admin/parametres} : politique de l'établissement (CU09), réglages oui ou non et quotas d'import, d'une liste fermée. */
@Path("/admin/parametres")
@NoStore
@RolesAllowed(Roles.ADMINISTRATEUR)
public class ParameterResource {

    /** Forme d'un entier positif ; les bornes de chaque quota sont contrôlées ensuite. */
    private static final Pattern NUMBER = Pattern.compile("[1-9][0-9]{0,6}");
    private static final Map<String, ImportQuota> QUOTAS = Arrays.stream(ImportQuota.values())
            .collect(Collectors.toUnmodifiableMap(ParameterResource::code, q -> q));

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
        policy.quotas(Requests.principal(sc)).forEach((quota, value) -> out.add(json(quota, value)));
        return out.build().toString();
    }

    /** {@code {"valeur":"oui"}} ou {@code {"valeur":"non"}} ; pour un quota, un entier dans ses bornes, en texte. Rien d'autre. */
    @PUT
    @Path("/{cle}")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.ADMINISTRATEUR)
    @RequireRecentAuth
    public String modifierParametre(@Context SecurityContext sc, @PathParam("cle") String key, InputStream body) {
        String text = Requests.onlyString(body, "valeur");
        ImportQuota quota = QUOTAS.get(key);
        if (quota != null) {
            if (!NUMBER.matcher(text).matches() || !quota.accepts(Integer.parseInt(text))) {
                throw new BadRequestException();
            }
            return json(quota, policy.setQuota(Requests.principal(sc), quota, Integer.parseInt(text))).build().toString();
        }
        boolean value = switch (text) {
            case "oui" -> true;
            case "non" -> false;
            default -> throw new BadRequestException();
        };
        TenantParameter parameter = TenantParameter.of(key).orElseThrow(NotFoundException::new);
        return json(parameter, policy.set(Requests.principal(sc), parameter, value)).build().toString();
    }

    private static JsonObjectBuilder json(ImportQuota quota, int value) {
        return Json.createObjectBuilder().add("cle", code(quota)).add("valeur", Integer.toString(value))
                .add("description", switch (quota) {
                    case FILES_PER_ACCOUNT -> "Fichiers importés par jour et par compte, au plus";
                    case FILES_PER_TENANT -> "Fichiers importés par jour dans l'établissement, au plus";
                    case MIB_PER_ACCOUNT -> "Volume importé par jour et par compte, au plus (Mio)";
                    case MIB_PER_TENANT -> "Volume importé par jour dans l'établissement, au plus (Mio)";
                }).add("minimum", quota.min()).add("maximum", quota.max());
    }

    /** Nom d'un quota dans l'API. */
    private static String code(ImportQuota quota) {
        return switch (quota) {
            case FILES_PER_ACCOUNT -> "import_fichiers_compte";
            case FILES_PER_TENANT -> "import_fichiers_etablissement";
            case MIB_PER_ACCOUNT -> "import_volume_compte";
            case MIB_PER_TENANT -> "import_volume_etablissement";
        };
    }

    private static JsonObjectBuilder json(TenantParameter parameter, boolean value) {
        return Json.createObjectBuilder().add("cle", parameter.code()).add("valeur", value ? "oui" : "non")
                .add("description", parameter.description());
    }
}
