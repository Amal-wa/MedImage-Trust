package tn.medimagetrust.api.rest;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.InMemoryAlertSink;
import tn.medimagetrust.audit.InMemoryAuditStore;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;

import java.util.Objects;

/**
 * Adaptateur : les événements d'audit de core ({@link AuditEvent}) sont écrits dans le journal chaîné du package
 * {@code audit} ({@link AuditLog}), sans modifier ce package.
 *
 * <p><b>Correspondance des types.</b> Le schéma de la chaîne est fermé ({@link EventType}) et n'a pas de champ
 * « motif » : le type commun exact et le code de motif (ou, s'il existe, l'identifiant de ressource) sont recopiés
 * dans le champ {@code resource} de la chaîne, sous la forme {@code TYPE:motif} ou {@code TYPE:ressource}.</p>
 *
 * <table>
 *   <caption>Type commun → type de la chaîne</caption>
 *   <tr><td>LOGIN_SUCCESS</td><td>AUTH_SUCCESS</td></tr>
 *   <tr><td>LOGIN_FAILURE, MFA_FAILURE</td><td>AUTH_FAILURE (compté par les alertes A1, A1B)</td></tr>
 *   <tr><td>TOKEN_REVOKED</td><td>LOGOUT (déconnexion volontaire)</td></tr>
 *   <tr><td>PRIVILEGE_CHANGE</td><td>ROLE_CHANGE (alerte A5)</td></tr>
 *   <tr><td>EMISSION</td><td>COPY_ISSUED</td></tr>
 *   <tr><td>DOWNLOAD</td><td>COPY_DOWNLOADED</td></tr>
 *   <tr><td>VERIFICATION</td><td>VERIFICATION_PERFORMED</td></tr>
 *   <tr><td>ACCESS_DENIED, AUTH_TOKEN_REJECTED, REAUTH_REQUIRED</td><td>ACCESS_DENIED</td></tr>
 *   <tr><td>SUSPICIOUS_FILE</td><td>FILE_REJECTED si refusé (alerte A2), FILE_IMPORTED sinon</td></tr>
 * </table>
 *
 * <p>Les seuls regroupements sont des variantes d'un même fait, comptées ensemble par les alertes : échec
 * d'authentification (A1, A1B) et accès refusé. Ils sont figés par {@code AuditAdaptersTest} : un nouveau
 * regroupement fait échouer le test. Le type commun exact reste dans {@code resource}.</p>
 *
 * <p><b>Écart connu.</b> La chaîne est encore en mémoire ({@link InMemoryAuditStore}) et les alertes restent dans un
 * {@link InMemoryAlertSink} : la persistance (PostgreSQL) et la livraison des alertes viennent au prompt 14.</p>
 *
 * <p>Une écriture impossible lève l'exception de {@link AuditLog} : l'appelant refuse l'opération (échec fermé).</p>
 */
@ApplicationScoped
public class AuditChainSink implements AuditSink {

    private final AuditLog log;

    /** Bean CDI : chaîne en mémoire (écart, persistance au prompt 14). */
    public AuditChainSink() {
        this(new AuditLog(new InMemoryAuditStore(), new AlertEngine(), new InMemoryAlertSink()));
    }

    /** Chaîne donnée (tests). */
    public AuditChainSink(AuditLog log) {
        this.log = Objects.requireNonNull(log, "log");
    }

    @Override
    public void record(AuditEvent event) {
        log.append(new tn.medimagetrust.audit.AuditEvent(event.timestamp(), type(event), event.actor(),
                resource(event), result(event), event.correlationId()));
    }

    static EventType type(AuditEvent e) {
        return switch (e.type()) {
            case LOGIN_SUCCESS -> EventType.AUTH_SUCCESS;
            case LOGIN_FAILURE, MFA_FAILURE -> EventType.AUTH_FAILURE;
            case TOKEN_REVOKED -> EventType.LOGOUT;
            case PRIVILEGE_CHANGE -> EventType.ROLE_CHANGE;
            case EMISSION -> EventType.COPY_ISSUED;
            case DOWNLOAD -> EventType.COPY_DOWNLOADED;
            case VERIFICATION -> EventType.VERIFICATION_PERFORMED;
            case ACCESS_DENIED, AUTH_TOKEN_REJECTED, REAUTH_REQUIRED -> EventType.ACCESS_DENIED;
            case SUSPICIOUS_FILE -> e.outcome() == AuditOutcome.FAILURE ? EventType.FILE_REJECTED
                    : EventType.FILE_IMPORTED;
        };
    }

    static Result result(AuditEvent e) {
        if (e.outcome() == AuditOutcome.SUCCESS) {
            return Result.SUCCESS;
        }
        return switch (e.type()) {
            case ACCESS_DENIED, AUTH_TOKEN_REJECTED, REAUTH_REQUIRED -> Result.DENIED;
            default -> Result.FAILURE;
        };
    }

    /** {@code TYPE:ressource} ou {@code TYPE:motif} : 64 caractères au plus (type ≤ 19, ressource ≤ 40, motif ≤ 32). */
    static String resource(AuditEvent e) {
        AuditEventType type = e.type();
        return type.name() + ":" + (e.resource() != null ? e.resource() : e.reason());
    }
}
