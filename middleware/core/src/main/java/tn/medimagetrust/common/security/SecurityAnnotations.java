package tn.medimagetrust.common.security;

import jakarta.ws.rs.Path;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/** Lecture et validation des annotations {@link RequireAttribute} et {@link RequireRecentAuth}. */
public final class SecurityAnnotations {

    /** Règle d'établissement {@code etab} : le paramètre de chemin doit être le tenant ({@code tid}) du jeton. */
    public static final String ETAB = "etab";

    /** Attribut {@code amr} (méthodes d'authentification). */
    public static final String AMR = "amr";

    private static final Pattern AMR_VALUE = Pattern.compile("[a-z]{2,16}");
    private static final Pattern PARAM = Pattern.compile("[A-Za-z][A-Za-z0-9_]{0,63}");

    private SecurityAnnotations() {
    }

    /** Règles de la classe puis de la méthode. */
    public static List<RequireAttribute> attributes(Class<?> resourceClass, Method method) {
        List<RequireAttribute> out = new ArrayList<>();
        if (resourceClass != null) {
            out.addAll(List.of(resourceClass.getAnnotationsByType(RequireAttribute.class)));
        }
        if (method != null) {
            out.addAll(List.of(method.getAnnotationsByType(RequireAttribute.class)));
        }
        return out;
    }

    /** Exigence de ré-authentification : celle de la méthode, sinon celle de la classe. */
    public static Optional<RequireRecentAuth> recentAuthRule(Class<?> resourceClass, Method method) {
        if (method != null && method.isAnnotationPresent(RequireRecentAuth.class)) {
            return Optional.of(method.getAnnotation(RequireRecentAuth.class));
        }
        if (resourceClass != null && resourceClass.isAnnotationPresent(RequireRecentAuth.class)) {
            return Optional.of(resourceClass.getAnnotation(RequireRecentAuth.class));
        }
        return Optional.empty();
    }

    /** Vrai si la règle a l'une des deux formes admises (sans vérifier le gabarit de chemin). */
    public static boolean isWellFormed(RequireAttribute rule) {
        if (ETAB.equals(rule.name())) {
            return rule.source() == RequireAttribute.Source.PATH_PARAM && PARAM.matcher(rule.param()).matches()
                    && rule.equals().isEmpty();
        }
        if (AMR.equals(rule.name())) {
            return rule.source() == RequireAttribute.Source.CONSTANT && AMR_VALUE.matcher(rule.equals()).matches()
                    && rule.param().isEmpty();
        }
        return false;
    }

    /**
     * Valide les annotations d'une méthode de ressource : forme des règles, paramètre de chemin présent dans le
     * gabarit {@code @Path} de la classe ou de la méthode, âge de ré-authentification strictement positif.
     *
     * @throws IllegalStateException annotation mal formée (le démarrage échoue)
     */
    public static void validate(Class<?> resourceClass, Method method) {
        String where = (resourceClass == null ? "?" : resourceClass.getName()) + "."
                + (method == null ? "?" : method.getName());
        String template = template(resourceClass) + "/" + template(method);
        for (RequireAttribute rule : attributes(resourceClass, method)) {
            if (!isWellFormed(rule)) {
                throw new IllegalStateException("Annotation @RequireAttribute mal formée sur " + where);
            }
            if (rule.source() == RequireAttribute.Source.PATH_PARAM
                    && !template.contains("{" + rule.param() + "}") && !template.contains("{" + rule.param() + ":")) {
                throw new IllegalStateException("Paramètre de chemin absent du gabarit @Path pour @RequireAttribute sur "
                        + where);
            }
        }
        recentAuthRule(resourceClass, method).ifPresent(r -> {
            if (r.maxAgeSeconds() <= 0) {
                throw new IllegalStateException("Annotation @RequireRecentAuth mal formée sur " + where);
            }
        });
    }

    private static String template(Class<?> type) {
        Path path = type == null ? null : type.getAnnotation(Path.class);
        return path == null ? "" : path.value();
    }

    private static String template(Method method) {
        Path path = method == null ? null : method.getAnnotation(Path.class);
        return path == null ? "" : path.value();
    }
}
