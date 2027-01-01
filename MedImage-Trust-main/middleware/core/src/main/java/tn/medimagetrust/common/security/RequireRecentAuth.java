package tn.medimagetrust.common.security;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Exige une authentification forte récente : si {@code auth_time} date de plus de {@link #maxAgeSeconds()}, la
 * requête est refusée en 401 avec
 * {@code WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age=…} (RFC 9470), et le client doit
 * faire ré-authentifier l'utilisateur. Vérifiée par {@link RecentAuthenticationFilter}.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.TYPE, ElementType.METHOD})
public @interface RequireRecentAuth {

    /** Âge maximal de l'authentification, en secondes (strictement positif). */
    int maxAgeSeconds() default 300;
}
