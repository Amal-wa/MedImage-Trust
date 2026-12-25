package tn.medimagetrust.iam.oauth;

import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Refus diagnosticables côté serveur. Chaque refus de {@code /oauth/authorize}, {@code /reauth},
 * {@code /oauth/token} et {@code /activation} écrit :
 * <ul>
 *   <li>une ligne de journal ({@link SafeLog}, préfixe {@code [corr=…]}) : point d'accès, code de raison, tenant
 *       déclaré et identifiant saisi (échappés par SafeLog), pseudonyme de l'adresse IP (HMAC du magasin de
 *       ralentissement, {@link ThrottleStore#pseudonym}) ;</li>
 *   <li>un événement d'audit dans la chaîne du tenant (plateforme si le tenant est refusé ou inconnu) :
 *       {@code LOGIN_REFUSED} ou {@code TOKEN_REFUSED}, motif = code en minuscules, acteur = {@code sub} si le compte
 *       est connu.</li>
 * </ul>
 * Jamais de mot de passe, de code TOTP, de code de secours, de code d'activation, de jeton ni d'adresse IP en clair. La réponse au client
 * ne dépend pas de la raison.
 */
public final class RefusalLog {

    /** Point d'accès qui refuse. */
    public enum Endpoint {
        AUTHORIZE("/oauth/authorize", AuditEventType.LOGIN_REFUSED),
        REAUTH("/reauth", AuditEventType.LOGIN_REFUSED),
        TOKEN("/oauth/token", AuditEventType.TOKEN_REFUSED),
        ACTIVATION("/activation", AuditEventType.LOGIN_REFUSED);

        private final String path;
        private final AuditEventType auditType;

        Endpoint(String path, AuditEventType auditType) {
            this.path = path;
            this.auditType = auditType;
        }

        public String path() {
            return path;
        }

        public AuditEventType auditType() {
            return auditType;
        }
    }

    private final ThrottleStore throttle;
    private final Supplier<Optional<AuditSink>> audit;
    private final Clock clock;

    public RefusalLog(ThrottleStore throttle, Supplier<Optional<AuditSink>> audit, Clock clock) {
        this.throttle = Objects.requireNonNull(throttle, "throttle");
        this.audit = Objects.requireNonNull(audit, "audit");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Écrit le refus (journal, puis audit ; journal seul pour {@link RefusalReason#audited() une raison non auditée}).
     *
     * @param chainTenant    chaîne d'audit : tenant actif du compte, ou null pour la plateforme
     * @param declaredTenant tenant tel que reçu (peut être faux ou absent), ou null
     * @param login          identifiant tel que reçu, ou null
     * @param actor          {@code sub} du compte s'il est connu, ou null
     * @param clientIp       adresse du client (jamais écrite en clair), ou null
     * @return vrai si l'événement d'audit est écrit
     */
    public boolean refused(Endpoint endpoint, RefusalReason reason, UUID chainTenant, String declaredTenant,
                           String login, String actor, String clientIp) {
        return refused(endpoint, reason, chainTenant, declaredTenant, login, actor, clientIp, login);
    }

    /**
     * Même chose ; {@code watched} : identifiant sous lequel l'essai est compté. Une ré-authentification n'a pas d'identifiant
     * saisi, mais compte avec les connexions du même compte.
     */
    boolean refused(Endpoint endpoint, RefusalReason reason, UUID chainTenant, String declaredTenant, String login,
                    String actor, String clientIp, String watched) {
        String ip = clientIp == null ? "inconnue" : pseudonym(clientIp);
        Object[] args = {endpoint.path(), reason.name(), declaredTenant == null ? "-" : declaredTenant,
                login == null ? "-" : login, ip, actor == null ? "-" : actor};
        String line = "Refus {0} : raison={1} tenant={2} identifiant={3} ip={4} compte={5}";
        if (!reason.audited()) {
            SafeLog.info(line, args); // visiteur sans session : ni avertissement ni audit (RefusalReason.NO_REFRESH)
            return false;
        }
        SafeLog.warn(line, args);
        if (endpoint.auditType() == AuditEventType.LOGIN_REFUSED
                && !watched(reason, declaredTenant, watched, actor, clientIp)) {
            return false; // compté, et résumé plus tard avec d'autres : le journal ne se remplit pas
        }
        UUID tenant = chainTenant == null ? TenantIds.PLATFORM : chainTenant;
        return Audit.record(audit.get(), AuditEvent.of(tenant, endpoint.auditType(), actor, null,
                AuditOutcome.FAILURE, reason.auditReason(), clock));
    }

    /**
     * Compte l'essai et lève les alertes dues ; vrai si le refus s'écrit un par un. Le même appel pour toute raison : ni la
     * réponse ni sa durée ne disent si le compte existe. Compteurs indisponibles : la connexion reste refusée, le refus s'écrit.
     */
    private boolean watched(RefusalReason reason, String tenant, String login, String actor, String clientIp) {
        String tried = login != null ? login : actor == null ? null : "#" + actor;
        try {
            return throttle.refused(new ThrottleStore.Refusal(tenant, tried, actor, clientIp,
                    reason != RefusalReason.THROTTLED && tried != null), clock.instant());
        } catch (RuntimeException e) {
            SafeLog.errorWithCause("Alertes sur les connexions indisponibles", e);
            return true;
        }
    }

    private String pseudonym(String clientIp) {
        try {
            return throttle.pseudonym(ThrottleStore.Scope.IP, clientIp);
        } catch (RuntimeException e) {
            return "indisponible"; // magasin ou clé indisponible : jamais l'adresse en clair
        }
    }
}
