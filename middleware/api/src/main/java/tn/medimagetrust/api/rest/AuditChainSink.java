package tn.medimagetrust.api.rest;

import jakarta.enterprise.context.ApplicationScoped;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.InMemoryAlertSink;
import tn.medimagetrust.audit.InMemoryAuditStore;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditSink;

import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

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
 *   <tr><td>KEY_ROTATION</td><td>KEY_ROTATION</td></tr>
 * </table>
 *
 * <p>Les seuls regroupements sont des variantes d'un même fait, comptées ensemble par les alertes : échec
 * d'authentification (A1, A1B) et accès refusé. Ils sont figés par {@code AuditAdaptersTest} : un nouveau
 * regroupement fait échouer le test. Le type commun exact reste dans {@code resource}.</p>
 *
 * <p><b>Une chaîne par tenant.</b> Chaque événement est écrit dans la chaîne du tenant qu'il porte
 * ({@link AuditEvent#tenant()}) : séquence, {@code prev_hash} et genèse ({@link AuditChainFormat#genesis}) propres au
 * tenant, de sorte que la chaîne d'un établissement se vérifie seule. Les événements de la plateforme (jeton refusé
 * avant d'en connaître le tenant, rotation des clés) vont dans la chaîne du tenant plateforme.</p>
 *
 * <p><b>Écart connu.</b> La chaîne est encore en mémoire ({@link InMemoryAuditStore}) et les alertes restent dans un
 * {@link InMemoryAlertSink} : la persistance (PostgreSQL, table {@code audit_log} à colonne {@code tenant_id} et
 * sécurité au niveau des lignes) et la livraison des alertes viennent au prompt 14.</p>
 *
 * <p>Une écriture impossible lève l'exception de {@link AuditLog} : l'appelant refuse l'opération (échec fermé).</p>
 */
@ApplicationScoped
public class AuditChainSink implements AuditSink {

    private final Function<UUID, AuditLog> factory;
    private final Map<UUID, AuditLog> logs = new ConcurrentHashMap<>();

    /** Bean CDI : une chaîne en mémoire par tenant (écart, persistance au prompt 14), alertes communes. */
    public AuditChainSink() {
        InMemoryAlertSink alerts = new InMemoryAlertSink();
        this.factory = tenant -> new AuditLog(new InMemoryAuditStore(tenant), new AlertEngine(), alerts);
    }

    /** Chaînes données (tests) : {@code factory} fournit la chaîne d'un tenant, appelée une fois par tenant. */
    public AuditChainSink(Function<UUID, AuditLog> factory) {
        this.factory = Objects.requireNonNull(factory, "factory");
    }

    /** Chaîne du tenant, créée à la première écriture. */
    public AuditLog log(UUID tenant) {
        return logs.computeIfAbsent(Objects.requireNonNull(tenant, "tenant"),
                t -> Objects.requireNonNull(factory.apply(t), "log"));
    }

    @Override
    public void record(AuditEvent event) {
        log(event.tenant()).append(new tn.medimagetrust.audit.AuditEvent(event.timestamp(), type(event),
                event.actor(), resource(event), result(event), event.correlationId()));
    }

    /** Type de la chaîne : correspondance unique de {@link AuditChainFormat#chainType} (core, partagée avec iam). */
    static EventType type(AuditEvent e) {
        return EventType.valueOf(AuditChainFormat.chainType(e));
    }

    /** Résultat de la chaîne : {@link AuditChainFormat#chainResult}. */
    static Result result(AuditEvent e) {
        return Result.valueOf(AuditChainFormat.chainResult(e));
    }

    /** {@code TYPE:ressource} ou {@code TYPE:motif} : {@link AuditChainFormat#chainResource} (64 caractères au plus). */
    static String resource(AuditEvent e) {
        return AuditChainFormat.chainResource(e);
    }
}
