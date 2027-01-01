package tn.medimagetrust.api.rest;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.PostgresAlertCounters;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.watch.RefusalBudget;

import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Predicate;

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
 *   <tr><td>EMISSION_DEGRADED</td><td>COPY_ISSUED_DEGRADED (alerte A4) ; écrit par la base, observé ici</td></tr>
 *   <tr><td>DOWNLOAD</td><td>COPY_DOWNLOADED</td></tr>
 *   <tr><td>COPY_PREVIEW</td><td>COPY_VIEWED</td></tr>
 *   <tr><td>INTEGRITY_FAILURE</td><td>ORIGINAL_HASH_MISMATCH (alerte A6)</td></tr>
 *   <tr><td>SERVICE_NOT_CONFIGURED</td><td>SERVICE_NOT_CONFIGURED (alerte du même nom)</td></tr>
 *   <tr><td>VERIFICATION</td><td>VERIFICATION_PERFORMED</td></tr>
 *   <tr><td>EXTRACTION</td><td>EXTRACTION_DENIED si refusée (alerte A3), EXTRACTION_PERFORMED sinon</td></tr>
 *   <tr><td>ANALYSIS</td><td>COPY_ANALYZED</td></tr>
 *   <tr><td>RESEARCH_EXPORT</td><td>RESEARCH_EXPORT_REFUSED si refusé ou en échec, RESEARCH_EXPORT sinon</td></tr>
 *   <tr><td>ACCESS_DENIED, AUTH_TOKEN_REJECTED, REAUTH_REQUIRED</td><td>ACCESS_DENIED</td></tr>
 *   <tr><td>SUSPICIOUS_FILE, IMPORT</td><td>FILE_REJECTED si refusé (alerte A2), FILE_IMPORTED sinon</td></tr>
 *   <tr><td>KEY_ROTATION</td><td>KEY_ROTATION</td></tr>
 *   <tr><td>RONI_VALIDATED, RONI_REFUSED</td><td>ROI_VALIDATED, ROI_REFUSED (alerte A4)</td></tr>
 * </table>
 *
 * <p>Les seuls regroupements sont des variantes d'un même fait, comptées ensemble par les alertes : échec
 * d'authentification (A1, A1B), accès refusé et fichier entrant. Ils sont figés par {@code AuditAdaptersTest} : un nouveau
 * regroupement fait échouer le test. Le type commun exact reste dans {@code resource}.</p>
 *
 * <p><b>Une chaîne par tenant.</b> Chaque événement est écrit dans la chaîne du tenant qu'il porte
 * ({@link AuditEvent#tenant()}) : séquence, {@code prev_hash} et genèse ({@link AuditChainFormat#genesis}) propres au
 * tenant, de sorte que la chaîne d'un établissement se vérifie seule. Les événements de la plateforme (jeton refusé
 * avant d'en connaître le tenant, rotation des clés) vont dans la chaîne du tenant plateforme.</p>
 *
 * <p><b>Persistance.</b> En production, la chaîne est la table {@code audit_log} ({@link PostgresAuditStore}), la même
 * que celle d'iam. Les alertes sont inscrites dans la chaîne ({@code ALERT_RAISED}) et signalées dans le journal du
 * serveur ({@link AlertLog}). Les règles à seuil comptent dans la chaîne elle-même ({@link PostgresAlertCounters}) : aucun
 * compteur dans l'application.</p>
 *
 * <p>Une écriture impossible lève l'exception de {@link AuditLog} : l'appelant refuse l'opération (échec fermé).</p>
 */
@ApplicationScoped
public class AuditChainSink implements AuditSink {

    private final Function<UUID, AuditLog> factory;
    private final Map<UUID, AuditLog> logs = new ConcurrentHashMap<>();

    @Inject
    ApiPersistence persistence;

    /** Vrai si l'événement s'écrit ; un refus répété à volonté par un client est borné ({@link RefusalBudget}). */
    private final Predicate<AuditEvent> budget;

    /** Bean CDI : la chaîne de chaque tenant dans PostgreSQL. */
    public AuditChainSink() {
        this.budget = event -> !RefusalBudget.covers(event) || persistence.sessions().inTransaction(event.tenant(),
                s -> RefusalBudget.take(s, event, event.timestamp()));
        this.factory = tenant -> new AuditLog(new PostgresAuditStore(persistence.sessions(), tenant),
                new AlertEngine(new PostgresAlertCounters(persistence.sessions(), tenant)), new AlertLog());
    }

    /** Chaînes données (tests) : {@code factory} fournit la chaîne d'un tenant, appelée une fois par tenant. */
    public AuditChainSink(Function<UUID, AuditLog> factory) {
        this.factory = Objects.requireNonNull(factory, "factory");
        this.budget = event -> true;
    }

    /** Chaîne du tenant, créée à la première écriture. */
    public AuditLog log(UUID tenant) {
        return logs.computeIfAbsent(Objects.requireNonNull(tenant, "tenant"),
                t -> Objects.requireNonNull(factory.apply(t), "log"));
    }

    @Override
    public void record(AuditEvent event) {
        if (budget.test(event)) {
            log(event.tenant()).append(chained(event));
        }
    }

    @Override
    public void observe(AuditEvent event) {
        log(event.tenant()).observe(chained(event));
    }

    private static tn.medimagetrust.audit.AuditEvent chained(AuditEvent event) {
        return new tn.medimagetrust.audit.AuditEvent(event.timestamp(), type(event), event.actor(), resource(event),
                result(event), event.correlationId());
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
