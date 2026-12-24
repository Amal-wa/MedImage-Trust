package tn.medimagetrust.api.keys;

import java.util.Objects;

/**
 * Établissement sans clé utilisable : aucune donnée ne peut être chiffrée ni signée. Rendue en 503 « service non
 * configuré », inscrite au journal d'audit et signalée par une alerte. Attendre n'y change rien : une personne doit agir
 * ({@code scripts/prod/api-admin.sh}).
 */
public final class ServiceNotConfiguredException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    /** Ce qui manque ; seul le code est écrit au journal. */
    public enum Missing {
        /** Aucune KEK active pour l'établissement. */
        ACTIVE_KEK("kek_active"),
        /** KEK enregistrée en base mais absente du magasin du serveur (restauration à faire). */
        STORED_KEK("kek_magasin"),
        /** Établissement destinataire sans KEK utilisable. */
        RECIPIENT_KEK("kek_destinataire"),
        /** Aucune KEK de la plateforme : les chaînes sans clé d'établissement ne sont pas ancrées. */
        PLATFORM_KEK("kek_plateforme"),
        /** Établissement sans numéro d'émetteur. */
        ISSUER("emetteur");

        private final String code;

        Missing(String code) {
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    private final Missing missing;

    public ServiceNotConfiguredException(Missing missing) {
        super("Service non configuré pour cet établissement (" + missing.code() + ")");
        this.missing = Objects.requireNonNull(missing, "motif");
    }

    public Missing missing() {
        return missing;
    }
}
