package tn.medimagetrust.api.emission;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.ws.rs.ServiceUnavailableException;
import org.hibernate.StatelessSession;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.DirectoryRepository;
import tn.medimagetrust.api.data.DirectoryRepository_;
import tn.medimagetrust.api.data.EmissionRepository;
import tn.medimagetrust.api.data.EmissionRepository_;
import tn.medimagetrust.api.data.EmissionRow;
import tn.medimagetrust.api.data.ImageRepository_;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.JobRepository_;
import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.api.data.PostgresKeyRegistry;
import tn.medimagetrust.api.data.ProcessingJobRow;
import tn.medimagetrust.api.data.ProtocolRow;
import tn.medimagetrust.api.data.RecipientRow;
import tn.medimagetrust.api.data.TenantIssuerRow;
import tn.medimagetrust.api.data.TenantPolicyRow;
import tn.medimagetrust.api.emission.EmissionRefusedException.Reason;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.jobs.ProcessingTimeoutException;
import tn.medimagetrust.api.keys.DepositKeyProvider;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException.Missing;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.ResearchHeader;
import tn.medimagetrust.embedding.EmbeddingException;
import tn.medimagetrust.watermark.FlowType;

import java.sql.SQLException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Émission clinique d'une copie (CU03) et export de recherche (CU04) : demande, traitement asynchrone, suivi, annuaire.
 *
 * <p><b>Traitement.</b> Original déchiffré et contrôlé, copie fabriquée et relue ({@link CopyMaker}), en deux fichiers
 * chiffrés : l'exemplaire de l'émetteur, avec sa KEK, et celui du destinataire, avec la KEK de <b>son</b> établissement. Le registre, le dépôt, les deux événements d'audit et la fin du traitement sont une seule transaction :
 * tout existe, ou rien. Aucune copie en clair n'est écrite sur le disque.</p>
 *
 * <p><b>Mode dégradé, jamais silencieux.</b> Une copie non marquée n'est émise que si l'image est non marquable, si la
 * personne l'a accepté dans sa demande et si l'établissement l'autorise. Un marquage en échec annule l'émission ; il ne
 * devient jamais une copie non marquée. L'alerte est écrite par la base dans la transaction du dépôt.</p>
 *
 * <p><b>Règle par cause</b> ({@link UnmarkedCopyRule}). Cause permise : attestation « aucun texte visible ». Cause soumise au
 * réglage de l'établissement, interdite par défaut : un motif de {@link #UNMARKED_REASONS}. Toute autre cause : refus.</p>
 *
 * <p><b>Recherche.</b> Habilitation nominative, protocole actif du laboratoire visé, attestation « aucun identifiant
 * incrusté », image marquable : jamais de copie non marquée. En-tête nettoyé et contrôlé (SEC-D06).</p>
 *
 * <p><b>Délai.</b> Après {@link #TIME_LIMIT}, un traitement est annulé pour le demandeur, et la base refuse de l'enregistrer :
 * une émission dite annulée ne peut pas aboutir ensuite. Le calcul seul est arrêté après {@link ProcessingQueue#TIME_LIMIT}.</p>
 */
@ApplicationScoped
public class EmissionService {

    /** Durée totale d'un traitement, attente comprise. */
    public static final Duration TIME_LIMIT = Duration.ofMinutes(5);
    /** Destinataires de copies marquées, par image, au-delà desquels une fuite ne s'attribue plus (SEC-D05). */
    public static final int MAX_RECIPIENTS = 64;

    /** Motifs d'une copie non marquée soumise au réglage de l'établissement : la même liste qu'en base (V10). */
    public static final Set<String> UNMARKED_REASONS = Set.of("urgence", "avis_diagnostique", "continuite_soins");

    static final String CLINICAL = "clinique";
    static final String RESEARCH = "recherche";
    /** Habilitation d'un export de recherche. */
    private static final String RESEARCH_CAPABILITY = "export_recherche";
    /** Type de traitement → flux. */
    private static final Map<String, String> FLOWS = Map.of("emission", CLINICAL, "export_recherche", RESEARCH);

    /**
     * État d'une émission pour son demandeur.
     *
     * @param state  {@code en_cours}, {@code emise}, {@code emise_degradee} ou {@code annulee}
     * @param reason motif d'une annulation, sinon {@code null}
     */
    public record Status(UUID id, UUID imageId, UUID recipientId, String flow, String state, String reason,
                         Instant createdAt) {
    }

    /**
     * Demande d'une personne.
     *
     * @param degradedAccepted accord explicite pour une copie non marquée ; sans effet sur une image marquable, toujours
     *                         marquée
     * @param unmarkedReason   motif de {@link #UNMARKED_REASONS}, lu seulement pour une cause soumise au réglage de
     *                         l'établissement, ou {@code null}
     * @param noVisibleText    attestation « aucun texte visible » d'une copie non marquée, lue seulement pour une cause
     *                         permise
     * @param protocolId       protocole de recherche ; {@code null} pour une émission clinique
     */
    public record Demand(UUID imageId, UUID recipientId, boolean degradedAccepted, String unmarkedReason,
                         boolean noVisibleText, UUID protocolId) {
        public Demand {
            if (unmarkedReason != null && !UNMARKED_REASONS.contains(unmarkedReason)) {
                throw new IllegalArgumentException("motif hors de la liste");
            }
        }

        public static Demand clinical(UUID imageId, UUID recipientId, boolean degradedAccepted, String unmarkedReason,
                                      boolean noVisibleText) {
            return new Demand(imageId, recipientId, degradedAccepted, unmarkedReason, noVisibleText, null);
        }

        /** L'appelant a vérifié l'attestation « aucun identifiant incrusté » (SEC-M05). */
        public static Demand research(UUID imageId, UUID laboratoryId, UUID protocolId) {
            return new Demand(imageId, laboratoryId, false, null, false, Objects.requireNonNull(protocolId, "protocole"));
        }

        String flow() {
            return protocolId == null ? CLINICAL : RESEARCH;
        }
    }

    /** Ce que les règles permettent : copie marquée ou non, motif ou attestation à garder, jeton de liaison. */
    private record Plan(boolean degraded, String reason, boolean attested, boolean token) {
    }

    /** Demande acceptée : identifiants seulement ; le traitement relit tout en base. */
    private record Order(UUID id, UUID tenant, UUID subject, Demand demand, boolean degraded, Instant deadline,
                         String correlation) {
        boolean research() {
            return demand.protocolId() != null;
        }
    }

    /** Destinataire joignable, KEK de son établissement comprise. */
    private record Destination(UUID recipient, int kid) {
    }

    /** Traitement arrêté avec un motif du contrat. */
    private static final class CancelledException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String reason;

        CancelledException(String reason) {
            super(reason, null, false, false);
            this.reason = reason;
        }
    }

    /** La politique du destinataire refuse les copies non marquées. */
    private static final class RefusedByRecipientException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        RefusedByRecipientException() {
            super("Copie refusée par le destinataire", null, false, false);
        }
    }

    private final DataSessions given;
    private final Supplier<Optional<AuditSink>> givenAudit;
    private final Clock clock;

    @Inject
    ApiPersistence persistence;
    @Inject
    Instance<AuditSink> auditSinks;
    @Inject
    KekStore keks;
    @Inject
    EncryptedFileStore files;
    @Inject
    ProcessingQueue queue;

    /** Bean CDI. */
    public EmissionService() {
        this.given = null;
        this.givenAudit = null;
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests). */
    public EmissionService(DataSessions sessions, KekStore keks, EncryptedFileStore files, ProcessingQueue queue,
                           AuditSink audit, Clock clock) {
        this.given = Objects.requireNonNull(sessions, "sessions");
        this.keks = Objects.requireNonNull(keks, "magasin");
        this.files = Objects.requireNonNull(files, "fichiers");
        this.queue = Objects.requireNonNull(queue, "file");
        this.givenAudit = () -> Optional.ofNullable(audit);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /** Destinataires actifs de l'annuaire vers lesquels un dépôt est permis pour ce flux. */
    public List<RecipientRow> recipients(MedImagePrincipal who, String flow) {
        return in(who.tid(), s -> {
            var reachable = new EmissionRepository_(s).targets(flow).stream()
                    .map(EmissionRepository.Target::recipientId).collect(Collectors.toSet());
            return new DirectoryRepository_(s).activeRecipients(flow).stream()
                    .filter(r -> reachable.contains(r.id)).toList();
        });
    }

    /** Protocoles actifs dont le laboratoire est joignable ; aucun pour un compte sans habilitation. */
    public List<ProtocolRow> protocols(MedImagePrincipal who) {
        return in(who.tid(), s -> {
            DirectoryRepository directory = new DirectoryRepository_(s);
            if (!entitled(directory, UUID.fromString(who.sub()))) {
                return List.<ProtocolRow>of();
            }
            var reachable = new EmissionRepository_(s).targets(RESEARCH).stream()
                    .map(EmissionRepository.Target::recipientId).collect(Collectors.toSet());
            return directory.activeProtocols().stream().filter(p -> reachable.contains(p.laboratoryId)).toList();
        });
    }

    /**
     * Accepte une demande et la confie à la file.
     *
     * @return vide si l'image, le destinataire ou le protocole n'existe pas pour cet établissement, ou si le compte n'a pas
     *         l'habilitation d'un export de recherche
     * @throws EmissionRefusedException      état de l'image, politique ou nombre de destinataires
     * @throws ServiceNotConfiguredException clé absente chez l'émetteur ou chez le destinataire
     * @throws ServiceUnavailableException   file pleine ; rien n'est émis
     */
    public Optional<Status> submit(MedImagePrincipal who, Demand demand) {
        UUID subject = UUID.fromString(who.sub());
        record Found(ImageRow image, EmissionRepository.Target target, Plan plan) {
        }
        Optional<Found> found;
        try {
            found = in(who.tid(), s -> {
                if (demand.protocolId() != null && protocol(s, subject, demand).isEmpty()) {
                    return Optional.empty();
                }
                Optional<EmissionRepository.Target> to = target(s, demand);
                return new ImageRepository_(s).image(demand.imageId()).filter(image -> to.isPresent())
                        .map(image -> new Found(image, to.get(), plan(s, who.tid(), subject, demand, image)));
            });
        } catch (EmissionRefusedException e) {
            refused(who, demand, "rules");
            throw e;
        }
        if (found.isEmpty()) {
            refused(who, demand, "not_allowed");
            return Optional.empty();
        }
        // Clés contrôlées avant d'accepter : la personne l'apprend tout de suite, pas dans un suivi.
        TenantKeyProvider own = new TenantKeyProvider(sessions(), who.tid(), keks);
        own.kek(own.activeKid());
        issuer(who.tid());
        new DepositKeyProvider(destination(found.get().target()).kid(), keks);

        Instant now = clock.instant();
        String corr = Correlation.isAcceptable(Correlation.current()) ? Correlation.current() : Correlation.newId();
        Order order = new Order(UUID.randomUUID(), who.tid(), subject, demand, found.get().plan().degraded(),
                now.plus(TIME_LIMIT), corr);
        ProcessingJobRow job = new ProcessingJobRow();
        job.id = order.id();
        job.kind = order.research() ? "export_recherche" : "emission";
        job.subject = order.subject();
        job.targetId = demand.imageId();
        job.recipientId = demand.recipientId();
        job.deadlineAt = order.deadline();
        in(who.tid(), s -> {
            new JobRepository_(s).insert(job);
            return null;
        });
        try {
            queue.submit(() -> run(order));
        } catch (ServiceUnavailableException e) {
            finish(order, "file_pleine");
            throw e;
        }
        return find(who, order.id());
    }

    /** Suivi, pour le demandeur seulement. */
    public Optional<Status> find(MedImagePrincipal who, UUID id) {
        UUID subject = UUID.fromString(who.sub());
        return in(who.tid(), s -> new JobRepository_(s).job(id, subject).filter(j -> FLOWS.containsKey(j.kind))
                .map(j -> {
                    Optional<EmissionRow> issued = new EmissionRepository_(s).emission(id, subject);
                    if (issued.isPresent()) {
                        return status(j, issued.get().status, null);
                    }
                    if (!"en_cours".equals(j.state)) {
                        return status(j, "annulee", j.reason);
                    }
                    // Serveur arrêté pendant le traitement, ou attente trop longue.
                    return clock.instant().isBefore(j.deadlineAt) ? status(j, "en_cours", null)
                            : status(j, "annulee", "delai_depasse");
                }));
    }

    private static Status status(ProcessingJobRow j, String state, String reason) {
        return new Status(j.id, j.targetId, j.recipientId, FLOWS.get(j.kind), state, reason, j.createdAt);
    }

    // ---------------------------------------------------------------------------------------------- règles

    /** Règles d'une demande, à l'acceptation puis au début du traitement. */
    private static Plan plan(StatelessSession s, UUID tenant, UUID subject, Demand d, ImageRow image) {
        if (d.protocolId() != null) {
            ProtocolRow protocol = protocol(s, subject, d)
                    .orElseThrow(() -> new EmissionRefusedException(Reason.PROTOCOL));
            if (!"marquable".equals(image.state)) {
                throw new EmissionRefusedException(Reason.STATE); // jamais de copie non marquée pour la recherche (RM05)
            }
            checkRecipients(s, d);
            return new Plan(false, null, true, protocol.tokenAllowed);
        }
        if (!degraded(image, d.degradedAccepted())) {
            checkRecipients(s, d);
            return new Plan(false, null, false, true);
        }
        Optional<TenantPolicyRow> policy = new DirectoryRepository_(s).policy(tenant);
        if (!policy.map(p -> p.degradedEmissionAllowed).orElse(false)) {
            throw new EmissionRefusedException(Reason.DEGRADED_FORBIDDEN);
        }
        UnmarkedCopyRule rule = UnmarkedCopyRule.of(image.notMarkableReason);
        if (rule == UnmarkedCopyRule.FORBIDDEN) {
            throw new EmissionRefusedException(Reason.CAUSE_FORBIDDEN);
        }
        // Une personne a vu du texte : aucune attestation ne l'efface.
        if (rule == UnmarkedCopyRule.ALLOWED && new ImageRepository_(s).burnedText(image.id) == 0) {
            if (!d.noVisibleText()) {
                throw new EmissionRefusedException(Reason.ATTESTATION_REQUIRED);
            }
            return new Plan(true, null, true, false);
        }
        if (!policy.get().burnedInEmissionAllowed) {
            throw new EmissionRefusedException(Reason.BURNED_IN_FORBIDDEN);
        }
        if (d.unmarkedReason() == null) {
            throw new EmissionRefusedException(Reason.REASON_REQUIRED);
        }
        return new Plan(true, d.unmarkedReason(), false, false);
    }

    /** Copie marquée ou non : l'état de l'image décide, jamais la demande seule. */
    private static boolean degraded(ImageRow image, boolean accepted) {
        return switch (image.state) {
            case "marquable" -> false;
            case "non_marquable" -> {
                if (!accepted) {
                    throw new EmissionRefusedException(Reason.STATE);
                }
                yield true;
            }
            default -> throw new EmissionRefusedException(Reason.STATE);
        };
    }

    private static void checkRecipients(StatelessSession s, Demand d) {
        if (new EmissionRepository_(s).otherRecipients(d.imageId(), d.recipientId()) >= MAX_RECIPIENTS) {
            throw new EmissionRefusedException(Reason.RECIPIENT_LIMIT);
        }
    }

    /** Protocole actif du laboratoire visé, pour un compte habilité seulement. */
    private static Optional<ProtocolRow> protocol(StatelessSession s, UUID subject, Demand d) {
        DirectoryRepository directory = new DirectoryRepository_(s);
        return entitled(directory, subject) ? directory.protocol(d.protocolId())
                .filter(p -> p.active && p.laboratoryId.equals(d.recipientId())) : Optional.empty();
    }

    private static boolean entitled(DirectoryRepository directory, UUID subject) {
        return directory.capabilities(subject, RESEARCH_CAPABILITY) == 1;
    }

    private static Optional<EmissionRepository.Target> target(StatelessSession s, Demand d) {
        return new EmissionRepository_(s).targets(d.flow()).stream()
                .filter(t -> t.recipientId().equals(d.recipientId())).findFirst();
    }

    /** Export de recherche refusé avant tout traitement : inscrit au journal ; la réponse ne dit pas pourquoi. */
    private void refused(MedImagePrincipal who, Demand demand, String reason) {
        if (demand.protocolId() != null && !Audit.record(audit(), AuditEvent.of(who.tid(),
                AuditEventType.RESEARCH_EXPORT, who.sub(), null, AuditOutcome.FAILURE, reason, clock))) {
            throw new ServiceUnavailableException(ProcessingQueue.RETRY_AFTER_SECONDS);
        }
    }

    private static Destination destination(EmissionRepository.Target target) {
        if (target.kid() == null) {
            throw new ServiceNotConfiguredException(Missing.RECIPIENT_KEK);
        }
        return new Destination(target.recipientId(), target.kid());
    }

    private int issuer(UUID tenant) {
        return in(tenant, s -> new KeyRepository_(s).issuer(tenant)).map((TenantIssuerRow r) -> r.issuerId)
                .orElseThrow(() -> new ServiceNotConfiguredException(Missing.ISSUER));
    }

    // ---------------------------------------------------------------------------------------------- traitement

    /** Tâche de la file : aucune exception n'en sort, toute fin est écrite dans le suivi. */
    private void run(Order o) {
        Correlation.set(o.correlation());
        try {
            queue.compute(() -> cancelOnFailure(o));
        } finally {
            Correlation.clear();
        }
    }

    private void cancelOnFailure(Order o) {
        try {
            emit(o);
            return;
        } catch (CancelledException e) {
            cancel(o, e.reason);
        } catch (ProcessingTimeoutException e) {
            cancel(o, "delai_depasse");
        } catch (RefusedByRecipientException e) {
            refusedByRecipient(o);
        } catch (StoredDicom.AlteredException e) {
            record(o, AuditEventType.INTEGRITY_FAILURE, o.demand().imageId(), "original");
            cancel(o, "original_altere");
        } catch (ServiceNotConfiguredException e) {
            record(o, AuditEventType.SERVICE_NOT_CONFIGURED, null, e.missing().code());
            cancel(o, "service_non_configure");
        } catch (CopyMaker.ControlException e) {
            cancel(o, "controle_copie_echec");
        } catch (ResearchHeader.ResidualIdentifierException e) {
            cancel(o, "identifiant_residuel");
        } catch (EmbeddingException e) {
            cancel(o, marking(o, e));
        } catch (RuntimeException e) {
            SafeLog.errorWithCause("Émission annulée par une erreur interne", e);
            cancel(o, "marquage_echec");
        }
    }

    private void emit(Order o) {
        if (!clock.instant().isBefore(o.deadline())) {
            throw new CancelledException("delai_depasse");
        }
        // Tout est relu : l'état, l'annuaire ou les clés ont pu changer pendant l'attente.
        record Found(ImageRow image, Optional<EmissionRepository.Target> target, Plan plan) {
        }
        Found found = in(o.tenant(), s -> {
            ImageRow image = new ImageRepository_(s).image(o.demand().imageId())
                    .orElseThrow(() -> new CancelledException("image_non_marquable"));
            try {
                Plan plan = plan(s, o.tenant(), o.subject(), o.demand(), image);
                if (plan.degraded() != o.degraded()) {
                    throw new CancelledException("image_non_marquable");
                }
                return new Found(image, target(s, o.demand()), plan);
            } catch (EmissionRefusedException e) {
                throw new CancelledException(switch (e.reason()) {
                    case DEGRADED_FORBIDDEN -> "mode_degrade_interdit";
                    case ATTESTATION_REQUIRED -> "attestation_absente";
                    case BURNED_IN_FORBIDDEN, REASON_REQUIRED -> "texte_incruste_interdit";
                    case PROTOCOL -> "protocole_non_autorise";
                    case STATE, RECIPIENT_LIMIT, CAUSE_FORBIDDEN -> "image_non_marquable";
                });
            }
        });
        Destination to = destination(found.target().orElseThrow(() -> new CancelledException("depot_refuse")));
        CryptoService theirs = new CryptoService(new DepositKeyProvider(to.kid(), keks));
        CryptoService own = new CryptoService(new TenantKeyProvider(sessions(), o.tenant(), keks));
        int kid = own.activeKid();
        List<UUID> written = new ArrayList<>(2);
        boolean keep = false;
        try {
            CopyMaker.Copy copy = copy(o, found.image(), found.plan(), own, shelf(own, kid, written));
            UUID mine = copy.file().id();
            UUID deposited = files.store(theirs, to.kid(), shelf(own, kid, written).read(copy.file()));
            written.add(deposited);
            EmissionRow row = row(o, found.plan(), copy, mine, kid);
            ProcessingQueue.checkpoint(); // après, l'émission est enregistrée : elle n'est plus interrompue
            in(o.tenant(), s -> {
                EmissionRepository emissions = new EmissionRepository_(s);
                emissions.insert(row);
                emissions.deposit(o.id(), o.correlation(), deposited, to.kid());
                if (new JobRepository_(s).complete(o.id(), clock.instant()) != 1) {
                    throw new CancelledException("delai_depasse");
                }
                return null;
            });
            keep = true;
        } catch (CancelledException | CopyMaker.ControlException | ProcessingTimeoutException e) {
            throw e;
        } catch (RuntimeException e) {
            // Réponse perdue pendant la validation : le registre dit si l'émission existe. Registre illisible : les deux
            // fichiers, chiffrés, sont gardés ; supprimer une copie déposée serait pire.
            keep = true;
            keep = in(o.tenant(), s -> new EmissionRepository_(s).recorded(o.id())) == 1;
            if (!keep) {
                String state = sqlState(e);
                if (EmissionRepository.REFUSED_BY_RECIPIENT.equals(state)) {
                    throw new RefusedByRecipientException();
                }
                if ("42501".equals(state)) {
                    throw new CancelledException("depot_refuse");
                }
                throw e;
            }
        } finally {
            if (!keep) {
                written.forEach(files::delete);
            }
        }
        if (o.degraded()) {
            observeDegraded(o);
        }
    }

    /** Fichiers chiffrés de l'émetteur ; chaque fichier écrit est ajouté à {@code written}. */
    private CopyMaker.Shelf shelf(CryptoService own, int kid, List<UUID> written) {
        return new CopyMaker.Shelf() {
            @Override
            public EncryptedFileStore.Stored write(EncryptedFileStore.Content content) {
                EncryptedFileStore.Stored file = files.store(own, kid, content);
                written.add(file.id());
                return file;
            }

            @Override
            public byte[] read(EncryptedFileStore.Stored file) {
                try {
                    return StoredDicom.bytes(files, own, kid, file.id(), file.sha256());
                } catch (StoredDicom.AlteredException e) {
                    throw new CopyMaker.ControlException(); // la copie, pas l'original
                }
            }
        };
    }

    private CopyMaker.Copy copy(Order o, ImageRow image, Plan plan, CryptoService own, CopyMaker.Shelf shelf) {
        Supplier<DicomImage> original = () -> StoredDicom.image(files, own, image.kekKid, image.fileId, image.sha256);
        if (plan.degraded()) {
            return CopyMaker.unmarked(original, shelf);
        }
        int kid = own.activeKid();
        CopyMaker.Recipe recipe = !o.research() ? CopyMaker.Recipe.CLINICAL
                : new CopyMaker.Recipe(FlowType.RESEARCH, plan.token(),
                uid -> own.pseudonym(kid, CopyMaker.bytes(o.demand().protocolId()), uid));
        return CopyMaker.marked(original, image, own, new PostgresKeyRegistry(sessions(), o.tenant(), clock),
                issuer(o.tenant()), o.id(), o.demand().recipientId(), clock.instant(), recipe, shelf);
    }

    private static EmissionRow row(Order o, Plan plan, CopyMaker.Copy copy, UUID file, int kid) {
        EmissionRow row = new EmissionRow();
        row.id = o.id();
        row.imageId = o.demand().imageId();
        row.recipientId = o.demand().recipientId();
        row.protocolId = o.demand().protocolId();
        row.flow = o.demand().flow();
        row.degraded = plan.degraded();
        row.unmarkedReason = plan.reason();
        row.burnedTextAttested = plan.attested();
        row.requestedBy = o.subject();
        row.fileId = file;
        row.kekKid = kid;
        row.copySha256 = copy.file().sha256();
        row.copyUidSha256 = copy.uidSha256();
        CopyMaker.Marking m = copy.marking();
        if (m != null) {
            row.signingKid = m.kid();
            row.proofSha256 = m.proofSha256();
            row.fCommit = m.fCommit();
            row.tokenVersion = m.tokenVersion();
            row.profileVersion = m.profileVersion();
            row.effectiveBits = m.effectiveBits();
            row.qimDelta = m.qimDelta();
            row.bitsStored = m.bitsStored();
            row.pixelRepresentation = m.pixelRepresentation();
            row.signedOutput = m.signedOutput();
        }
        return row;
    }

    /**
     * Marquage impossible ou contrôle final en échec : l'image devient non marquable (SEC-M04), avec son motif. Cette
     * cause ne permet aucune copie non marquée : l'image se réimporte, et l'essai de l'import conclut.
     */
    private String marking(Order o, EmbeddingException e) {
        String notMarkable = switch (e.reason()) {
            case FINAL_CHECK_FAILED, F_DEVIATION_EXCEEDED -> "controle_copie_echec";
            case EMBEDDING_RANGE_UNSUPPORTED -> "profil_non_pris_en_charge";
            default -> null;
        };
        SafeLog.warn("Marquage en échec ({0})", e.auditCode());
        if (notMarkable == null) {
            return "marquage_echec";
        }
        try {
            in(o.tenant(), s -> new ImageRepository_(s).notMarkable(o.demand().imageId(), notMarkable));
        } catch (RuntimeException db) {
            SafeLog.errorWithCause("Statut « non marquable » non enregistré", db);
        }
        return "controle_copie_echec".equals(notMarkable) ? notMarkable : "marquage_echec";
    }

    /** L'événement et son alerte sont déjà dans la chaîne ; reste à compter les émissions dégradées (alerte A4). */
    private void observeDegraded(Order o) {
        try {
            audit().orElseThrow().observe(event(o, AuditEventType.EMISSION_DEGRADED, o.id(), AuditOutcome.SUCCESS, "issued"));
        } catch (RuntimeException e) {
            SafeLog.errorWithCause("Alerte A4 non évaluée après une émission dégradée", e);
        }
    }

    private void cancel(Order o, String reason) {
        record(o, o.research() ? AuditEventType.RESEARCH_EXPORT : AuditEventType.EMISSION, o.id(), reason);
        finish(o, reason);
    }

    /** Le refus va dans les deux chaînes d'audit, avec la fin du traitement, en une transaction de la base. */
    private void refusedByRecipient(Order o) {
        try {
            in(o.tenant(), s -> {
                new EmissionRepository_(s).refused(o.id(), o.correlation());
                return null;
            });
        } catch (RuntimeException e) {
            // Politique changée entre-temps, ou base indisponible : l'émission reste annulée, et tracée chez l'émetteur.
            SafeLog.errorWithCause("Refus du destinataire non enregistré", e);
            cancel(o, "depot_refuse");
        }
    }

    /** Un échec d'écriture est déjà signalé par Audit ; l'émission n'existe pas dans tous les cas. */
    private void record(Order o, AuditEventType type, UUID resource, String reason) {
        Audit.record(audit(), event(o, type, resource, AuditOutcome.FAILURE, reason));
    }

    private AuditEvent event(Order o, AuditEventType type, UUID resource, AuditOutcome outcome, String reason) {
        return AuditEvent.of(o.tenant(), type, o.subject().toString(), resource == null ? null : resource.toString(),
                outcome, reason, clock);
    }

    private void finish(Order o, String reason) {
        try {
            in(o.tenant(), s -> new JobRepository_(s).finish(o.id(), "echec", reason, clock.instant()));
        } catch (RuntimeException e) {
            // Suivi illisible maintenant : il dira « délai dépassé » ensuite.
            SafeLog.errorWithCause("Fin d'une émission non enregistrée", e);
        }
    }

    // ---------------------------------------------------------------------------------------------- aides

    private static String sqlState(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SQLException sql) {
                return sql.getSQLState();
            }
        }
        return null;
    }

    private <T> T in(UUID tenant, Function<StatelessSession, T> work) {
        return sessions().inTransaction(tenant, work);
    }

    private DataSessions sessions() {
        return given != null ? given : persistence.sessions();
    }

    private Optional<AuditSink> audit() {
        if (givenAudit != null) {
            return givenAudit.get();
        }
        try {
            return auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
