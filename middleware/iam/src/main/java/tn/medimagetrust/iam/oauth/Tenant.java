package tn.medimagetrust.iam.oauth;

/**
 * Tenant ({@code tid}) des jetons sans état d'iam. Le multi-tenant n'existe pas encore : le champ est présent dans
 * chaque code et chaque jeton de rafraîchissement, avec cette valeur unique ; toute autre valeur est refusée.
 */
public final class Tenant {

    /** Seule valeur acceptée tant que le multi-tenant n'est pas en place. */
    public static final String DEFAULT = "default";

    private Tenant() {
    }
}
