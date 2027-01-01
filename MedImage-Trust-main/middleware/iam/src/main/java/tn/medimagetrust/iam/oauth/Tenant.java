package tn.medimagetrust.iam.oauth;

/**
 * Tenant ({@code tid}) des jetons sans état d'iam : l'identifiant canonique du tenant (établissement) du compte
 * ({@code common.tenant.TenantIds}), jamais la plateforme. Un code ou un jeton de rafraîchissement dont le
 * {@code tid} n'est pas un tenant d'établissement est refusé à l'ouverture ({@link PasetoGrantTokens}).
 */
public final class Tenant {

    /**
     * Valeur unique du {@code tid} pendant la phase 2 (avant le multi-tenant). Elle est désormais <b>refusée</b> : les
     * comptes de la phase 2 appartiennent au tenant par défaut créé par la migration
     * ({@code api/db/migration/V2__audit_log_multi_tenant.sql}), dont l'identifiant est un UUID ; les jetons émis avec cette
     * valeur ne s'ouvrent plus.
     */
    public static final String DEFAULT = "default";

    private Tenant() {
    }
}
