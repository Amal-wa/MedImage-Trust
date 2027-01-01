package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.json.JsonObject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.testsupport.IamFixture;

import java.io.IOException;
import java.io.Reader;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Comptes et activation : le contrat de la PWA ({@code frontend/openapi/medimage.yaml}, opérations dont le serveur est l'hôte
 * iam) et les ressources disent la même chose (chemin, méthode, rôles, ré-authentification, champs des réponses).
 */
@Tag("SEC03")
@DisplayName("Contrat de la PWA et ressources d'iam : comptes et activation")
class AccountContractTest {

    private static final java.nio.file.Path CONTRACT = java.nio.file.Path.of("..", "..", "frontend", "openapi",
            "medimage.yaml");

    private record Operation(String method, String path, Set<String> roles, boolean reauth) {
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> contract() throws IOException {
        try (Reader in = Files.newBufferedReader(CONTRACT, StandardCharsets.UTF_8)) {
            return (Map<String, Object>) new Yaml(new SafeConstructor(new LoaderOptions())).load(in);
        }
    }

    @Test
    @DisplayName("Mêmes opérations, chemins, rôles et ré-authentification")
    @SuppressWarnings("unchecked")
    void sameOperations() throws IOException {
        Map<String, Operation> expected = new TreeMap<>();
        for (var path : ((Map<String, Map<String, Object>>) contract().get("paths")).entrySet()) {
            List<Map<String, Object>> servers = (List<Map<String, Object>>) path.getValue().get("servers");
            if (servers == null) {
                continue;
            }
            assertTrue(servers.stream().allMatch(s -> ((String) s.get("url")).startsWith("https://iam.")), path.getKey());
            for (String method : List.of("get", "post", "put", "patch", "delete")) {
                if (path.getValue().get(method) instanceof Map<?, ?> o) {
                    Map<String, Object> op = (Map<String, Object>) o;
                    boolean open = op.get("security") instanceof List<?> l && l.isEmpty();
                    Set<String> roles = Set.copyOf((List<String>) op.getOrDefault("x-roles", List.of()));
                    assertEquals(open, roles.isEmpty(), "opération publique, ou réservée à des rôles : " + path.getKey());
                    expected.put((String) op.get("operationId"), new Operation(method.toUpperCase(Locale.ROOT),
                            path.getKey(), roles, Boolean.TRUE.equals(op.get("x-reauth"))));
                }
            }
        }
        Map<String, Operation> actual = new TreeMap<>();
        for (Class<?> type : List.of(AccountResource.class, ActivationResource.class)) {
            for (Method m : type.getDeclaredMethods()) {
                String verb = m.isAnnotationPresent(GET.class) ? "GET" : m.isAnnotationPresent(POST.class) ? "POST"
                        : m.isAnnotationPresent(PATCH.class) ? "PATCH" : null;
                if (verb == null) {
                    assertTrue(!Modifier.isPublic(m.getModifiers()) || m.isSynthetic(), "méthode publique sans verbe : " + m);
                    continue;
                }
                RolesAllowed roles = m.getAnnotation(RolesAllowed.class);
                assertEquals(roles == null, m.isAnnotationPresent(PermitAll.class), m.getName());
                assertEquals(roles != null, type.isAnnotationPresent(AdminOnly.class), "filtre de rôle : " + m.getName());
                Path sub = m.getAnnotation(Path.class);
                actual.put(m.getName(), new Operation(verb, type.getAnnotation(Path.class).value()
                        + (sub == null ? "" : sub.value()), roles == null ? Set.of() : Set.of(roles.value()),
                        m.isAnnotationPresent(RequireRecentAuth.class)));
            }
        }
        assertEquals(8, expected.size());
        assertEquals(expected, actual);
    }

    @Test
    @DisplayName("Réponses réelles : champs obligatoires présents, aucun champ hors du contrat")
    @SuppressWarnings("unchecked")
    void sameFields() throws IOException {
        Map<String, Map<String, Object>> schemas = (Map<String, Map<String, Object>>)
                ((Map<String, Object>) contract().get("components")).get("schemas");
        IamFixture f = new IamFixture(new PasswordHasher.Params(1024, 1, 1));
        IamFixture.TestAccount admin = f.createAccount("admin-h1", List.of(Roles.ADMINISTRATEUR));
        AccountApi api = new AccountApi(f).as(f.tenant, admin.id(), Roles.ADMINISTRATEUR);
        JsonObject created = api.post("/admin/comptes", "{\"identifiant\":\"bob-h1\",\"roles\":[\"clinicien\"]}").json();
        matches(schemas.get("CompteEtCode"), created);
        matches(schemas.get("Compte"), created.getJsonObject("compte"));
        assertTrue(created.getString("codeActivation").matches((String) ((Map<String, Map<String, Object>>)
                schemas.get("CompteEtCode").get("properties")).get("codeActivation").get("pattern")));
        for (JsonObject c : api.get("/admin/comptes").json().getJsonArray("comptes").getValuesAs(JsonObject.class)) {
            matches(schemas.get("Compte"), c);
        }
    }

    @SuppressWarnings("unchecked")
    private static void matches(Map<String, Object> schema, JsonObject actual) {
        assertNotNull(schema);
        Set<String> known = ((Map<String, Object>) schema.get("properties")).keySet();
        assertTrue(known.containsAll(actual.keySet()), "champ hors du contrat : " + actual.keySet());
        assertTrue(actual.keySet().containsAll((List<String>) schema.get("required")), "champ absent : " + actual.keySet());
    }
}
