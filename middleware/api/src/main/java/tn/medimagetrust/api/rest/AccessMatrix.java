package tn.medimagetrust.api.rest;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.HttpMethod;
import jakarta.ws.rs.Path;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.SecurityAnnotations;

import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static tn.medimagetrust.common.security.Roles.ADMINISTRATEUR;
import static tn.medimagetrust.common.security.Roles.ALL;
import static tn.medimagetrust.common.security.Roles.CHERCHEUR;
import static tn.medimagetrust.common.security.Roles.CLINICIEN;
import static tn.medimagetrust.common.security.Roles.RESPONSABLE_SECURITE;
import static tn.medimagetrust.common.security.Roles.SPECIALISTE;

/**
 * Matrice des droits d'api : <b>source unique</b> (dossier v2.6, annexe G ; {@code middleware/api/docs/droits.md}).
 *
 * <p>Une ligne par opération : méthode HTTP, gabarit de chemin, rôles admis, ré-authentification exigée. Elle est
 * appliquée par {@link AccessMatrixFilter} et comparée au démarrage aux annotations de chaque méthode de ressource
 * ({@link AccessMatrixFeature}). {@code AccessMatrixTest} la compare au contrat de la PWA et joue chaque rôle sur
 * chaque opération.</p>
 *
 * <p>Ce qui dépend de la ressource (tenant, émetteur, destinataire, habilitation) n'est pas ici : la ressource est
 * cherchée dans le tenant du jeton et une recherche vide donne le même 404.</p>
 *
 * <p>Les comptes ({@code /admin/comptes}) sont servis par l'hôte iam : ils ne figurent pas dans cette table.</p>
 */
public final class AccessMatrix {

    /** Âge maximal de l'authentification pour une opération critique, en secondes (SEC02). */
    public static final int REAUTH_SECONDS = 300;

    /**
     * Une opération.
     *
     * @param operation identifiant de l'opération dans le contrat ; écrit dans l'audit d'un refus
     * @param method    méthode HTTP
     * @param template  gabarit de chemin, sous {@code /api}
     * @param roles     rôles admis ; vide seulement pour une opération publique
     * @param reauth    vrai si une authentification de moins de {@value #REAUTH_SECONDS} s est exigée
     * @param isPublic  vrai si aucun jeton n'est exigé
     */
    public record Rule(String operation, String method, String template, Set<String> roles, boolean reauth,
                       boolean isPublic) {
        public Rule {
            Objects.requireNonNull(operation, "operation");
            Objects.requireNonNull(method, "method");
            Objects.requireNonNull(template, "template");
            roles = Set.copyOf(roles);
            if (isPublic != roles.isEmpty() || isPublic && reauth) {
                throw new IllegalArgumentException("Règle incohérente : " + operation);
            }
        }
    }

    private static final List<Rule> RULES = List.of(
            open("sante", "GET", "/health"),
            new Rule("whoami", "GET", "/whoami", ALL, false, false),

            rule("listerImages", "GET", "/images", CLINICIEN, SPECIALISTE),
            rule("importerImage", "POST", "/images", CLINICIEN, SPECIALISTE),
            rule("lireImage", "GET", "/images/{imageId}", CLINICIEN, SPECIALISTE),
            rule("apercuImage", "GET", "/images/{imageId}/apercu", CLINICIEN, SPECIALISTE),
            rule("masqueRoni", "GET", "/images/{imageId}/roni-masque", CLINICIEN, SPECIALISTE),
            rule("deciderRoni", "POST", "/images/{imageId}/decision-roni", CLINICIEN, SPECIALISTE),

            rule("listerDestinataires", "GET", "/destinataires", CLINICIEN),
            rule("listerProtocoles", "GET", "/protocoles", CLINICIEN),
            critical("emettreClinique", "POST", "/emissions", CLINICIEN),
            rule("lireEmission", "GET", "/emissions/{emissionId}", CLINICIEN),
            critical("exporterRecherche", "POST", "/exports-recherche", CLINICIEN),

            rule("listerReception", "GET", "/reception", SPECIALISTE, CHERCHEUR),
            rule("lireCopieRecue", "GET", "/reception/{emissionId}", SPECIALISTE, CHERCHEUR),
            rule("apercuCopie", "GET", "/reception/{emissionId}/apercu", SPECIALISTE, CHERCHEUR),
            rule("telechargerCopie", "GET", "/reception/{emissionId}/copie", SPECIALISTE, CHERCHEUR),

            rule("verifier", "POST", "/verifications", SPECIALISTE, RESPONSABLE_SECURITE),
            rule("lireVerification", "GET", "/verifications/{traitementId}", SPECIALISTE, RESPONSABLE_SECURITE),
            critical("extraireLien", "POST", "/extractions-lien", CLINICIEN),
            critical("analyser", "POST", "/analyses", RESPONSABLE_SECURITE),
            rule("lireAnalyse", "GET", "/analyses/{traitementId}", RESPONSABLE_SECURITE),

            rule("listerAlertes", "GET", "/alertes", RESPONSABLE_SECURITE),
            rule("lireJournal", "GET", "/journal", RESPONSABLE_SECURITE),
            rule("verifierChaine", "POST", "/journal/verification", RESPONSABLE_SECURITE),

            rule("listerParametres", "GET", "/admin/parametres", ADMINISTRATEUR),
            critical("modifierParametre", "PUT", "/admin/parametres/{cle}", ADMINISTRATEUR),

            rule("listerCles", "GET", "/cles", RESPONSABLE_SECURITE),
            critical("enregistrerCle", "POST", "/cles", RESPONSABLE_SECURITE),
            critical("renouvelerCle", "POST", "/cles/{kid}/renouvellement", RESPONSABLE_SECURITE),
            critical("revoquerCle", "POST", "/cles/{kid}/revocation", RESPONSABLE_SECURITE));

    private static final Map<String, Rule> BY_ROUTE = index(RULES);

    private AccessMatrix() {
    }

    /** Toutes les opérations. */
    public static List<Rule> rules() {
        return RULES;
    }

    /** Règle d'une méthode de ressource, d'après ses annotations {@code @Path} et sa méthode HTTP. */
    public static Optional<Rule> find(Class<?> resourceClass, Method method) {
        if (resourceClass == null || method == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(BY_ROUTE.get(route(httpMethod(method), template(resourceClass, method))));
    }

    /**
     * Compare les annotations d'une méthode de ressource à la matrice.
     *
     * @throws IllegalStateException opération absente de la matrice, ou rôles ou ré-authentification différents : le
     *                               démarrage échoue
     */
    static void validate(Class<?> resourceClass, Method method) {
        String where = resourceClass.getSimpleName() + "." + method.getName();
        Rule rule = find(resourceClass, method)
                .orElseThrow(() -> new IllegalStateException("Opération absente de la matrice des droits : " + where));
        if (!declaredRoles(resourceClass, method).equals(rule.roles())) {
            throw new IllegalStateException("Rôles différents de la matrice des droits : " + where);
        }
        Optional<RequireRecentAuth> recent = SecurityAnnotations.recentAuth(resourceClass, method);
        if (recent.isPresent() != rule.reauth()
                || recent.isPresent() && recent.get().maxAgeSeconds() != REAUTH_SECONDS) {
            throw new IllegalStateException("Ré-authentification différente de la matrice des droits : " + where);
        }
    }

    /** Rôles annotés, la méthode avant la classe ; vide pour {@code @PermitAll}. */
    private static Set<String> declaredRoles(Class<?> type, Method method) {
        for (var element : List.of(method, type)) {
            if (element.isAnnotationPresent(DenyAll.class)) {
                break;
            }
            RolesAllowed roles = element.getAnnotation(RolesAllowed.class);
            if (roles != null) {
                return Set.of(roles.value());
            }
            if (element.isAnnotationPresent(PermitAll.class)) {
                return Set.of();
            }
        }
        throw new IllegalStateException("Aucune annotation de rôle : " + type.getSimpleName() + "." + method.getName());
    }

    private static String httpMethod(Method method) {
        for (Annotation a : method.getAnnotations()) {
            HttpMethod http = a.annotationType().getAnnotation(HttpMethod.class);
            if (http != null) {
                return http.value();
            }
        }
        return "";
    }

    private static String template(Class<?> type, Method method) {
        StringBuilder out = new StringBuilder();
        for (Path path : new Path[] {type.getAnnotation(Path.class), method.getAnnotation(Path.class)}) {
            String value = path == null ? "" : path.value().replaceAll("^/+|/+$", "");
            if (!value.isEmpty()) {
                out.append('/').append(value);
            }
        }
        return out.toString();
    }

    private static String route(String method, String template) {
        return method + " " + template;
    }

    private static Rule open(String operation, String method, String template) {
        return new Rule(operation, method, template, Set.of(), false, true);
    }

    private static Rule rule(String operation, String method, String template, String... roles) {
        return new Rule(operation, method, template, Set.of(roles), false, false);
    }

    private static Rule critical(String operation, String method, String template, String... roles) {
        return new Rule(operation, method, template, Set.of(roles), true, false);
    }

    private static Map<String, Rule> index(List<Rule> rules) {
        Map<String, Rule> out = new LinkedHashMap<>();
        for (Rule r : rules) {
            if (out.put(route(r.method(), r.template()), r) != null) {
                throw new IllegalStateException("Opération en double : " + r.operation());
            }
        }
        return Map.copyOf(out);
    }
}
