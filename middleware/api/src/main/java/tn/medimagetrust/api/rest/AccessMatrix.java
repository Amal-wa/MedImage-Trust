package tn.medimagetrust.api.rest;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.HttpMethod;
import jakarta.ws.rs.Path;
import tn.medimagetrust.common.limit.RequestFamily;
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

import static tn.medimagetrust.common.limit.RequestFamily.ADMINISTRATION;
import static tn.medimagetrust.common.limit.RequestFamily.CHECK;
import static tn.medimagetrust.common.limit.RequestFamily.EMISSION;
import static tn.medimagetrust.common.limit.RequestFamily.IMPORT;
import static tn.medimagetrust.common.limit.RequestFamily.READ;
import static tn.medimagetrust.common.security.Roles.ADMINISTRATEUR;
import static tn.medimagetrust.common.security.Roles.ALL;
import static tn.medimagetrust.common.security.Roles.CHERCHEUR;
import static tn.medimagetrust.common.security.Roles.CLINICIEN;
import static tn.medimagetrust.common.security.Roles.RESPONSABLE_SECURITE;
import static tn.medimagetrust.common.security.Roles.SPECIALISTE;

/**
 * Matrice des droits d'api : <b>source unique</b> (dossier v2.6, annexe G ; {@code middleware/api/docs/droits.md}).
 *
 * <p>Une ligne par opération : méthode HTTP, gabarit de chemin, rôles admis, ré-authentification exigée, famille de limite. Elle est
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
     * @param family    famille dont la limite par compte s'applique ({@link UsageLimitFilter}) ; {@code null} seulement pour une
     *                  opération publique, qui n'a pas de compte
     */
    public record Rule(String operation, String method, String template, Set<String> roles, boolean reauth,
                       boolean isPublic, RequestFamily family) {
        public Rule {
            Objects.requireNonNull(operation, "operation");
            Objects.requireNonNull(method, "method");
            Objects.requireNonNull(template, "template");
            roles = Set.copyOf(roles);
            if (isPublic != roles.isEmpty() || isPublic && reauth || isPublic != (family == null)) {
                throw new IllegalArgumentException("Règle incohérente : " + operation);
            }
        }
    }

    private static final List<Rule> RULES = List.of(
            open("sante", "GET", "/health"),
            new Rule("whoami", "GET", "/whoami", ALL, false, false, READ),

            rule(READ, "listerImages", "GET", "/images", CLINICIEN, SPECIALISTE),
            rule(IMPORT, "importerImage", "POST", "/images", CLINICIEN, SPECIALISTE),
            rule(READ, "lireImage", "GET", "/images/{imageId}", CLINICIEN, SPECIALISTE),
            rule(READ, "apercuImage", "GET", "/images/{imageId}/apercu", CLINICIEN, SPECIALISTE),
            rule(READ, "masqueRoni", "GET", "/images/{imageId}/roni-masque", CLINICIEN, SPECIALISTE),
            rule(IMPORT, "deciderRoni", "POST", "/images/{imageId}/decision-roni", CLINICIEN, SPECIALISTE),

            rule(READ, "listerDestinataires", "GET", "/destinataires", CLINICIEN),
            rule(READ, "listerProtocoles", "GET", "/protocoles", CLINICIEN),
            critical(EMISSION, "emettreClinique", "POST", "/emissions", CLINICIEN),
            rule(READ, "lireEmission", "GET", "/emissions/{emissionId}", CLINICIEN),
            critical(EMISSION, "exporterRecherche", "POST", "/exports-recherche", CLINICIEN),

            rule(READ, "listerReception", "GET", "/reception", SPECIALISTE, CHERCHEUR),
            rule(READ, "lireCopieRecue", "GET", "/reception/{emissionId}", SPECIALISTE, CHERCHEUR),
            rule(READ, "apercuCopie", "GET", "/reception/{emissionId}/apercu", SPECIALISTE, CHERCHEUR),
            rule(READ, "telechargerCopie", "GET", "/reception/{emissionId}/copie", SPECIALISTE, CHERCHEUR),

            rule(CHECK, "verifier", "POST", "/verifications", SPECIALISTE, RESPONSABLE_SECURITE),
            rule(READ, "lireVerification", "GET", "/verifications/{traitementId}", SPECIALISTE, RESPONSABLE_SECURITE),
            critical(CHECK, "extraireLien", "POST", "/extractions-lien", CLINICIEN),
            critical(CHECK, "analyser", "POST", "/analyses", RESPONSABLE_SECURITE),
            rule(READ, "lireAnalyse", "GET", "/analyses/{traitementId}", RESPONSABLE_SECURITE),

            rule(READ, "listerAlertes", "GET", "/alertes", RESPONSABLE_SECURITE),
            rule(CHECK, "qualifierAlerte", "POST", "/alertes/{id}/qualification", RESPONSABLE_SECURITE),
            rule(READ, "lireJournal", "GET", "/journal", RESPONSABLE_SECURITE),
            rule(CHECK, "verifierChaine", "POST", "/journal/verification", RESPONSABLE_SECURITE),

            rule(ADMINISTRATION, "listerParametres", "GET", "/admin/parametres", ADMINISTRATEUR),
            critical(ADMINISTRATION, "modifierParametre", "PUT", "/admin/parametres/{cle}", ADMINISTRATEUR),

            rule(ADMINISTRATION, "listerCles", "GET", "/cles", RESPONSABLE_SECURITE),
            critical(ADMINISTRATION, "creerCle", "POST", "/cles", RESPONSABLE_SECURITE),
            critical(ADMINISTRATION, "renouvelerCle", "POST", "/cles/{kid}/renouvellement", RESPONSABLE_SECURITE),
            critical(ADMINISTRATION, "revoquerCle", "POST", "/cles/{kid}/revocation", RESPONSABLE_SECURITE));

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
        Optional<RequireRecentAuth> recent = SecurityAnnotations.recentAuthRule(resourceClass, method);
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
        return new Rule(operation, method, template, Set.of(), false, true, null);
    }

    private static Rule rule(RequestFamily family, String operation, String method, String template, String... roles) {
        return new Rule(operation, method, template, Set.of(roles), false, false, family);
    }

    private static Rule critical(RequestFamily family, String operation, String method, String template, String... roles) {
        return new Rule(operation, method, template, Set.of(roles), true, false, family);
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
