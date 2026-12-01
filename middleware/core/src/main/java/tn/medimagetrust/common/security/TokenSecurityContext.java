package tn.medimagetrust.common.security;

import jakarta.ws.rs.core.SecurityContext;

import java.security.Principal;
import java.util.Objects;

/**
 * Contexte de sécurité installé par {@link AuthenticationFilter} : {@code isUserInRole} lit les rôles du jeton, ce qui
 * fait fonctionner {@code @RolesAllowed} avec le filtre de rôles de RESTEasy ({@code resteasy.role.based.security}).
 */
public final class TokenSecurityContext implements SecurityContext {

    /** Schéma d'authentification. */
    public static final String SCHEME = "Bearer";

    private final MedImagePrincipal principal;
    private final boolean secure;

    public TokenSecurityContext(MedImagePrincipal principal, boolean secure) {
        this.principal = Objects.requireNonNull(principal, "principal");
        this.secure = secure;
    }

    private TokenSecurityContext(boolean secure) {
        this.principal = null;
        this.secure = secure;
    }

    /**
     * Contexte d'une requête sans jeton : aucun principal, aucun rôle, aucun schéma. Il remplace celui du conteneur, pour
     * qu'aucune identité ne vienne d'ailleurs que du jeton (échec fermé).
     */
    public static TokenSecurityContext anonymous(boolean secure) {
        return new TokenSecurityContext(secure);
    }

    @Override
    public Principal getUserPrincipal() {
        return principal;
    }

    @Override
    public boolean isUserInRole(String role) {
        return principal != null && role != null && principal.roles().contains(role);
    }

    @Override
    public boolean isSecure() {
        return secure;
    }

    @Override
    public String getAuthenticationScheme() {
        return principal == null ? null : SCHEME;
    }
}
