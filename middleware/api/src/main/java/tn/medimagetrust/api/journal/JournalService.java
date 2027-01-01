package tn.medimagetrust.api.journal;

import jakarta.data.Limit;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.ServiceUnavailableException;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.AuditLogRow;
import tn.medimagetrust.api.data.AuditRepository;
import tn.medimagetrust.api.data.AuditRepository_;
import tn.medimagetrust.api.data.KeyRepository;
import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.AlertSink;
import tn.medimagetrust.audit.Anchor;
import tn.medimagetrust.audit.AnchorService;
import tn.medimagetrust.audit.AnchorStore;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.AuditVerifier;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.ProblemKind;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.audit.VerificationReport;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.function.Function;

/**
 * Journal d'audit d'un établissement : lecture (CU10), alertes, vérification et ancrage (SEC09).
 *
 * <p>Lecture seule : aucune méthode ne modifie ni ne supprime une entrée. Une vérification et un ancrage <b>ajoutent</b>
 * chacun une entrée, avec leur résultat.</p>
 *
 * <p>Une chaîne dont la vérification échoue n'est jamais ancrée : l'ancrage signerait la falsification. Toute autre chaîne
 * l'est, celle de la plateforme comprise ({@link ChainKeys}).</p>
 */
@ApplicationScoped
public class JournalService {

    /** Acteur des tâches de la plateforme. */
    public static final String SYSTEM = "system";
    /** Une seule vérification à la demande à la fois : elle relit toute la chaîne. */
    private static final long RETRY_SECONDS = 30;

    /**
     * Page du journal.
     *
     * @param next numéro à donner dans {@link JournalSearch#before()} pour la suite
     */
    public record Entries(List<AuditLogRow> rows, OptionalLong next) {
    }

    /**
     * Alerte et ce qui l'a déclenchée.
     *
     * @param actor   compte concerné ; vide si aucun événement de la même requête ne le donne
     * @param repeats répétitions du même cas ; vide pour une règle qui n'en compte pas
     */
    public record RaisedAlert(AuditLogRow row, AlertRule rule, Optional<String> actor,
                              Optional<AuditRepository.Repeats> repeats) {
        /** Alerte sans compteur. */
        public RaisedAlert(AuditLogRow row, AlertRule rule, Optional<String> actor) {
            this(row, rule, actor, Optional.empty());
        }
    }

    /** Page d'alertes. */
    public record Alerts(List<RaisedAlert> rows, OptionalLong next) {
    }

    private final DataSessions given;
    private final Clock clock;
    private final Semaphore onDemand = new Semaphore(1);

    @Inject
    ApiPersistence persistence;
    @Inject
    KekStore keks;
    @Inject
    AnchorVolumes volumes;

    /** Bean CDI. */
    public JournalService() {
        this.given = null;
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (outil, tests). */
    public JournalService(DataSessions sessions, KekStore keks, AnchorVolumes volumes, Clock clock) {
        this.given = Objects.requireNonNull(sessions, "sessions");
        this.keks = Objects.requireNonNull(keks, "magasin");
        this.volumes = Objects.requireNonNull(volumes, "volumes");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    // ---------------------------------------------------------------------------------------------- lecture

    /** Page du journal de l'établissement, la plus récente d'abord. */
    public Entries entries(UUID tenant, JournalSearch search) {
        return in(tenant, r -> page(r, search));
    }

    /** Page des alertes inscrites dans la chaîne, la plus récente d'abord. */
    public Alerts alerts(UUID tenant, JournalSearch search) {
        return in(tenant, r -> {
            Entries page = page(r, search);
            Map<Long, AuditRepository.Repeats> repeats = r.repeats(tenant, page.rows().stream().map(row -> row.seq).toList());
            return new Alerts(page.rows().stream().map(row -> alert(r, row)).map(a -> new RaisedAlert(a.row(), a.rule(),
                    a.actor(), Optional.ofNullable(repeats.get(a.row().seq)))).toList(), page.next());
        });
    }

    private static Entries page(AuditRepository journal, JournalSearch s) {
        List<AuditLogRow> read = journal.search(s.before(), s.type() == null ? null : s.type().name(),
                s.rule() == null ? null : s.rule().name(), s.correlation(), s.from().toEpochMilli(), s.to().toEpochMilli(),
                s.size() + 1);
        if (read.size() <= s.size()) {
            return new Entries(read, OptionalLong.empty());
        }
        List<AuditLogRow> rows = read.subList(0, s.size());
        return new Entries(rows, OptionalLong.of(rows.getLast().seq));
    }

    private static RaisedAlert alert(AuditRepository journal, AuditLogRow row) {
        AlertRule rule = AlertRule.valueOf(row.resource.split(":", 2)[0]);
        if (!SYSTEM.equals(row.actor)) {
            return new RaisedAlert(row, rule, Optional.of(row.actor)); // alerte d'iam : l'administrateur ou le compte
        }
        // Hors requête (outil du serveur), la corrélation est la même pour tous : elle ne désigne aucun événement.
        if (Correlation.NONE.equals(row.corr)) {
            return new RaisedAlert(row, rule, Optional.empty());
        }
        return new RaisedAlert(row, rule, journal.trigger(row.corr, row.seq, Limit.of(1)).stream().findFirst()
                .map(e -> e.actor).filter(a -> !SYSTEM.equals(a)));
    }

    // ---------------------------------------------------------------------------------------------- vérification

    /**
     * Vérifie la chaîne à la demande.
     *
     * @throws ServiceUnavailableException une autre vérification est en cours (503, {@code Retry-After})
     */
    public VerificationReport verifyOnDemand(UUID tenant, String actor) {
        if (!onDemand.tryAcquire()) {
            throw new ServiceUnavailableException(RETRY_SECONDS);
        }
        try {
            return verify(tenant, actor);
        } finally {
            onDemand.release();
        }
    }

    /**
     * Relit toute la chaîne et tous ses ancrages, puis inscrit le résultat. Anomalie : alerte A7.
     *
     * @throws RuntimeException journal, volume d'ancrage ou clé illisible : aucun résultat, jamais « intègre »
     */
    public VerificationReport verify(UUID tenant, String actor) {
        PostgresAuditStore store = store(tenant);
        AnchorStore primary = volumes.primary(tenant);
        AnchorStore copy = volumes.copy(tenant);
        List<LocalDate> announced = announced(tenant);
        VerificationReport report = new AuditVerifier(store, primary, copy, keys(tenant), alert -> { }, clock).verify();

        // Un ancrage inscrit au journal et absent des deux volumes : ses fichiers ont été effacés.
        List<LocalDate> present = new ArrayList<>(primary.days());
        present.addAll(copy.days());
        List<VerificationReport.Problem> problems = new ArrayList<>(report.problems());
        announced.stream().filter(day -> !present.contains(day)).forEach(day -> problems.add(
                new VerificationReport.Problem(ProblemKind.ANCHOR_MISSING, -1, "ancrage effacé : " + day)));
        report = new VerificationReport(problems.isEmpty(), report.entriesChecked(), report.anchorsChecked(), problems);

        write(tenant, EventType.CHAIN_VERIFIED, actor, "chain:" + report.entriesChecked() + "." + problems.size(),
                report.ok() ? Result.SUCCESS : Result.FAILURE);
        if (!report.ok()) {
            raise(tenant, AlertRule.A7);
        }
        return report;
    }

    /** Jours ancrés d'après le journal ; une entrée d'une autre forme est ignorée (la chaîne est vérifiée à part). */
    private List<LocalDate> announced(UUID tenant) {
        List<LocalDate> days = new ArrayList<>();
        for (AuditLogRow row : in(tenant, r -> r.latestOf(EventType.CHAIN_ANCHORED.name(), Limit.of(400)))) {
            try {
                days.add(LocalDate.parse(row.resource.substring("anchor:".length(), row.resource.indexOf('.'))));
            } catch (DateTimeParseException | IndexOutOfBoundsException e) {
                SafeLog.warn("Entrée {0} du journal : ancrage illisible", row.seq);
            }
        }
        return days;
    }

    // ---------------------------------------------------------------------------------------------- ancrage

    /** Vrai si le journal de l'établissement a déjà son ancrage du jour. */
    public boolean anchoredToday(UUID tenant) {
        return volumes.primary(tenant).read(today()).isPresent() && volumes.copy(tenant).read(today()).isPresent();
    }

    /** Vrai si l'ancrage du jour est sur le volume principal, mais pas encore sur la copie. */
    boolean halfAnchored(UUID tenant) {
        return volumes.primary(tenant).read(today()).isPresent() && volumes.copy(tenant).read(today()).isEmpty();
    }

    /**
     * Signe la tête de la chaîne et l'écrit sur les deux volumes. Son empreinte est aussi inscrite dans le journal du
     * serveur. À appeler seulement après une vérification réussie.
     *
     * @throws RuntimeException ancrage impossible ; alerte {@code ANCHOR_FAILURE} déjà inscrite
     */
    public Anchor anchor(UUID tenant) {
        AlertSink sink = alert -> raise(tenant, alert.rule());
        Anchor anchor;
        try {
            anchor = new AnchorService(store(tenant), volumes.primary(tenant), volumes.copy(tenant), keys(tenant), sink, clock)
                    .anchorToday();
        } catch (IllegalStateException e) {
            // Volume refusé avant même l'appel du service d'ancrage ; une seule alerte par jour dans tous les cas.
            raise(tenant, AlertRule.ANCHOR_FAILURE);
            throw e;
        }
        SafeLog.info("Ancrage du journal {0}, {1} : entrée {2}, empreinte {3}", tenant, anchor.day(), anchor.lastSeq(),
                HexFormat.of().formatHex(anchor.headHash()));
        write(tenant, EventType.CHAIN_ANCHORED, SYSTEM, "anchor:" + anchor.day() + "." + anchor.lastSeq(), Result.SUCCESS);
        return anchor;
    }

    /** Vrai si cette chaîne a une clé d'ancrage : celle de l'établissement, sinon celle de la plateforme. */
    boolean anchorable(UUID tenant) {
        try {
            keys(tenant).activeKid();
            return true;
        } catch (ServiceNotConfiguredException e) {
            return false;
        }
    }

    /** Vrai si la clé active qui protège cette chaîne n'a aucun export hors ligne. */
    boolean exportMissing(UUID tenant) {
        return sessions().inTransaction(tenant, s -> {
            KeyRepository keys = new KeyRepository_(s);
            return TenantIds.PLATFORM.equals(tenant)
                    ? keys.platformKeks().stream().anyMatch(k -> k.active() && k.exportedAt() == null)
                    : keys.activeKek().filter(k -> k.exportedAt == null).isPresent();
        });
    }

    /** Inscrit un fichier orphelin dans la chaîne de la plateforme ; faux s'il y est déjà. */
    boolean orphan(UUID file) {
        if (in(TenantIds.PLATFORM, r -> r.countOf(EventType.ORPHAN_FILE.name(), file.toString())) > 0) {
            return false;
        }
        write(TenantIds.PLATFORM, EventType.ORPHAN_FILE, SYSTEM, file.toString(), Result.FAILURE);
        return true;
    }

    // ---------------------------------------------------------------------------------------------- écritures

    /** Date de la dernière entrée de ce type écrite par la plateforme. */
    Optional<Instant> last(UUID tenant, EventType type) {
        return in(tenant, r -> r.latestOf(type.name(), SYSTEM, Limit.of(1))).stream().findFirst()
                .map(row -> Instant.ofEpochMilli(row.tsMs));
    }

    /** Date de la première entrée ; vide si la chaîne est vide. */
    Optional<Instant> started(UUID tenant) {
        return in(tenant, r -> r.oldest(Limit.of(1))).stream().findFirst().map(row -> Instant.ofEpochMilli(row.tsMs));
    }

    /** Inscrit une alerte de la plateforme, une fois par jour et par règle ; la suite du jour est déjà au journal. */
    void raise(UUID tenant, AlertRule rule) {
        long midnight = today().atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli();
        if (in(tenant, r -> r.alertsSince(rule.name(), midnight)) == 0) {
            write(tenant, EventType.ALERT_RAISED, SYSTEM, rule.name(), Result.SUCCESS);
        }
        SafeLog.warn("Alerte de sécurité {0} sur le journal d'audit", rule);
    }

    AuditEntry write(UUID tenant, EventType type, String actor, String resource, Result result) {
        return store(tenant).appendNext(new AuditEvent(clock.instant(), type, actor, resource, result,
                Correlation.current()));
    }

    LocalDate today() {
        return clock.instant().atZone(ZoneOffset.UTC).toLocalDate();
    }

    // ---------------------------------------------------------------------------------------------- aides

    private PostgresAuditStore store(UUID tenant) {
        return new PostgresAuditStore(sessions(), tenant);
    }

    private ChainKeys keys(UUID tenant) {
        return new ChainKeys(sessions(), tenant, keks);
    }

    private <T> T in(UUID tenant, Function<AuditRepository, T> work) {
        return sessions().inTransaction(tenant, s -> work.apply(new AuditRepository_(s)));
    }

    DataSessions sessions() {
        return given != null ? given : persistence.sessions();
    }
}
