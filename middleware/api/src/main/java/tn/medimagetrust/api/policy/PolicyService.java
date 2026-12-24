package tn.medimagetrust.api.policy;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.DirectoryRepository_;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;

import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/**
 * Politique de l'établissement. La base écrit l'événement d'audit, l'alerte A5 et le changement dans une seule
 * transaction ({@code tenant_policy_set}) : journal refusé, réglage inchangé.
 */
@ApplicationScoped
public class PolicyService {

    private final DataSessions given;

    @Inject
    ApiPersistence persistence;

    /** Bean CDI. */
    public PolicyService() {
        this.given = null;
    }

    /** Sessions données (tests). */
    public PolicyService(DataSessions sessions) {
        this.given = Objects.requireNonNull(sessions, "sessions");
    }

    /** Valeur de chaque réglage. */
    public Map<TenantParameter, Boolean> values(MedImagePrincipal who) {
        return sessions().inTransaction(who.tid(), s -> {
            var policy = new DirectoryRepository_(s).policy(who.tid());
            Map<TenantParameter, Boolean> out = new EnumMap<>(TenantParameter.class);
            for (TenantParameter p : TenantParameter.values()) {
                out.put(p, p.in(policy));
            }
            return out;
        });
    }

    /** Change un réglage et rend la valeur relue en base. Même valeur : rien n'est écrit. */
    public boolean set(MedImagePrincipal who, TenantParameter parameter, boolean value) {
        boolean changed = sessions().inTransaction(who.tid(), s -> new DirectoryRepository_(s)
                .setPolicy(parameter.column(), value, who.sub(), Correlation.current()));
        if (changed) {
            SafeLog.warn("Alerte de sécurité {0} : politique d'un établissement modifiée", AlertRule.A5);
        }
        return values(who).get(parameter);
    }

    private DataSessions sessions() {
        return given != null ? given : persistence.sessions();
    }
}
