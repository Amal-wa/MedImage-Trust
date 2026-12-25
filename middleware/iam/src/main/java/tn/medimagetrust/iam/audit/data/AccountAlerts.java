package tn.medimagetrust.iam.audit.data;

import tn.medimagetrust.common.audit.AuditEvent;

import java.util.Optional;

/**
 * Changements de compte qui lèvent l'alerte A5 pour le responsable sécurité : rôle donné ou retiré, second facteur retiré (seul
 * ou avec un mot de passe oublié), compte administrateur créé ou réactivé. La création d'un autre compte, une désactivation et un
 * nouveau code sont au journal, sans alerte.
 */
final class AccountAlerts {

    /** Fin de la ressource d'un rôle d'administrateur donné : {@code <compte>.aad}. */
    private static final String ADMIN_ADDED = ".aad";

    private AccountAlerts() {
    }

    /** Précision de l'alerte ({@code <compte>.<code>}), ou vide si ce changement n'en lève pas. */
    static Optional<String> detail(AuditEvent event) {
        return switch (event.type()) {
            case PRIVILEGE_CHANGE -> switch (event.reason()) {
                case "role_granted", "role_revoked" -> Optional.of(event.resource());
                case "role_added" -> Optional.of(event.resource()).filter(r -> r.endsWith(ADMIN_ADDED));
                default -> Optional.empty();
            };
            case ACCOUNT_ADMIN -> switch (event.reason()) {
                case "mfa_reset" -> Optional.of(coded(event, ".mfa"));
                case "password_reset" -> Optional.of(coded(event, ".pwd"));
                case "admin_enabled" -> Optional.of(coded(event, ".on"));
                default -> Optional.empty();
            };
            default -> Optional.empty();
        };
    }

    /** Les outils du serveur n'écrivent que l'identifiant du compte : le code est ajouté. */
    private static String coded(AuditEvent event, String code) {
        return event.resource().endsWith(code) ? event.resource() : event.resource() + code;
    }
}
