package tn.medimagetrust.common.security;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Règle ABAC sur un attribut du jeton, vérifiée par {@link AttributeAuthorizationFilter} après le contrôle des rôles.
 *
 * <p>Deux formes seulement :</p>
 * <pre>
 * &#64;RequireAttribute(name = "etab", source = PATH_PARAM, param = "etab")  // tenant (tid) du jeton = paramètre
 * &#64;RequireAttribute(name = "amr", equals = "otp")                       // second facteur utilisé
 * </pre>
 *
 * <ul>
 *   <li>{@code etab} désigne une ressource d'un établissement, c'est-à-dire d'un tenant : le paramètre de chemin doit
 *       être égal au {@code tid} du jeton vérifié ; un refus répond <b>404</b> uniforme (on ne révèle pas qu'elle
 *       existe dans un autre tenant).</li>
 *   <li>{@code amr} est un attribut d'identité : un refus répond <b>403</b>.</li>
 * </ul>
 *
 * Toute autre combinaison est mal formée et fait échouer le <b>démarrage</b> ({@link SecurityAnnotationsFeature}).
 * Les annotations de la classe et de la méthode s'appliquent toutes.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
@Repeatable(RequireAttribute.List.class)
public @interface RequireAttribute {

    /** Attribut du jeton : {@code etab} ou {@code amr}. */
    String name();

    /** Origine de la valeur attendue. */
    Source source() default Source.CONSTANT;

    /** Nom du paramètre de chemin (avec {@link Source#PATH_PARAM}). */
    String param() default "";

    /** Valeur attendue (avec {@link Source#CONSTANT}). */
    String equals() default "";

    /** Origine de la valeur attendue. */
    enum Source {
        /** Valeur fixe {@link #equals()}. */
        CONSTANT,
        /** Paramètre de chemin {@link #param()}. */
        PATH_PARAM
    }

    /** Conteneur de répétition. */
    @Documented
    @Retention(RetentionPolicy.RUNTIME)
    @Target({ElementType.TYPE, ElementType.METHOD})
    @interface List {
        RequireAttribute[] value();
    }
}
