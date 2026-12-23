package tn.medimagetrust.api.cli;

import tn.medimagetrust.api.data.AuditRepository_;
import tn.medimagetrust.api.data.DirectoryRepository;
import tn.medimagetrust.api.data.DirectoryRepository_;
import tn.medimagetrust.api.data.KekKeyRow;
import tn.medimagetrust.api.data.KeyRepository;
import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.data.ProtocolRow;
import tn.medimagetrust.api.data.RecipientRow;
import tn.medimagetrust.api.data.SigningKeyRow;
import tn.medimagetrust.api.data.TenantIssuerRow;
import tn.medimagetrust.api.journal.AnchorVolumes;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.NewKek;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.AuditException;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.audit.VerificationReport;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.crypto.Ed25519;
import tn.medimagetrust.crypto.KekArchive;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.SortedMap;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Pattern;

/** Opérations de {@link ApiAdmin}. Chaque écriture est précédée de son événement d'audit. */
final class ApiAdminService {

    /** Refus : message fixe, rien n'est changé. */
    static final class Refusal extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Refusal(String message) {
            super(message);
        }
    }

    /** Journal en anomalie : chaque résultat est inscrit, rien d'autre n'est changé. */
    static final class JournalAnomaly extends RuntimeException {
        private static final long serialVersionUID = 1L;

        JournalAnomaly(int chains) {
            super("Journal : " + chains + " chaîne(s) à examiner. Copier la base et les ancrages avant toute réparation.");
        }
    }

    private static final Pattern SAFE_USER = Pattern.compile("[A-Za-z0-9._-]{1,32}");

    private final DataSessions sessions;
    private final KekStore store;
    private final Clock clock;
    private final Function<String, char[]> secrets;
    private final PrintWriter out;

    ApiAdminService(DataSessions sessions, KekStore store, Clock clock, Function<String, char[]> secrets,
                    PrintWriter out) {
        this.sessions = sessions;
        this.store = store;
        this.clock = clock;
        this.secrets = secrets;
        this.out = out;
    }

    void execute(ApiAdmin.Options o) {
        switch (o.command()) {
            case ISSUER -> issuer(o.uuid("--tenant"), o.text("--label"));
            case KEY_NEW -> newKey(o.uuid("--tenant"));
            case KEYS -> keys(o.uuid("--tenant"));
            case KEY_EXPORT -> export(Path.of(o.text("--file")));
            case KEY_RESTORE -> restore(Path.of(o.text("--file")));
            case POLICY -> {
                boolean allowed = o.on("--degraded");
                write(o.uuid("--tenant"), EventType.ROLE_CHANGE, "policy_degraded_" + o.text("--degraded"),
                        r -> r.savePolicy(o.uuid("--tenant"), allowed));
                out.println(allowed ? "Émission dégradée autorisée." : "Émission dégradée interdite.");
            }
            case SECOND_PERSON -> {
                boolean required = o.on("--active");
                write(o.uuid("--tenant"), EventType.ROLE_CHANGE, "policy_second_person_" + o.text("--active"),
                        r -> r.saveSecondPerson(o.uuid("--tenant"), required));
                out.println(required ? "Validation par une deuxième personne exigée."
                        : "Validation par une deuxième personne non exigée.");
            }
            case BURNED_IN -> {
                boolean allowed = o.on("--active");
                write(o.uuid("--tenant"), EventType.ROLE_CHANGE, "policy_burned_in_" + o.text("--active"),
                        r -> r.saveBurnedIn(o.uuid("--tenant"), allowed));
                out.println(allowed ? "Copie non marquée d'une image à texte incrusté autorisée, avec un motif."
                        : "Copie non marquée d'une image à texte incrusté interdite.");
            }
            case UNMARKED_COPIES -> {
                boolean accepted = o.on("--accept");
                write(o.uuid("--tenant"), EventType.ROLE_CHANGE, "policy_unmarked_accept_" + o.text("--accept"),
                        r -> r.saveRejectUnmarked(o.uuid("--tenant"), !accepted));
                out.println(accepted ? "Copies non marquées acceptées à la réception."
                        : "Copies non marquées refusées à la réception.");
            }
            case EXCHANGE -> exchange(o);
            case RECIPIENT_ADD -> addRecipient(o);
            case RECIPIENT_SET -> {
                UUID id = o.uuid("--id");
                require(o.uuid("--tenant"), r -> r.recipient(id).isPresent(), "Destinataire introuvable");
                write(o.uuid("--tenant"), EventType.ROLE_CHANGE, "recipient_" + o.text("--active") + ":" + id,
                        r -> r.setRecipientActive(id, o.on("--active")));
                out.println("Destinataire modifié.");
            }
            case PROTOCOL_ADD -> addProtocol(o);
            case PROTOCOL_SET -> {
                UUID id = o.uuid("--id");
                require(o.uuid("--tenant"), r -> r.protocol(id).isPresent(), "Protocole introuvable");
                write(o.uuid("--tenant"), EventType.ROLE_CHANGE, "protocol_" + o.text("--active") + ":" + id,
                        r -> r.setProtocolActive(id, o.on("--active")));
                out.println("Protocole modifié.");
            }
            case CAPABILITY -> capability(o);
            case JOURNAL_VERIFY -> verifyJournals();
        }
    }

    // ------------------------------------------------------------------------------------------- établissement

    private void issuer(UUID tenant, String label) {
        require(tenant, r -> r.tenantActive(tenant), "Établissement inconnu ou suspendu");
        if (issuerOf(tenant).isPresent()) {
            throw new Refusal("Établissement déjà déclaré");
        }
        audit(tenant, EventType.KEY_REGISTRY_CHANGE, "issuer_new");
        int id = sessions.inTransaction(tenant, s -> {
            KeyRepository keys = new KeyRepository_(s);
            TenantIssuerRow issuer = new TenantIssuerRow();
            issuer.tenantId = tenant;
            issuer.issuerId = keys.nextIssuerId();
            issuer.label = label;
            keys.insert(issuer);
            return issuer.issuerId;
        });
        out.println("Établissement déclaré, numéro d'émetteur " + id + ". Étape suivante : key-new.");
    }

    private void exchange(ApiAdmin.Options o) {
        UUID tenant = o.uuid("--tenant");
        UUID to = o.uuid("--to");
        if (tenant.equals(to)) {
            throw new Refusal("Une relation d'échange lie deux établissements différents");
        }
        for (UUID site : List.of(tenant, to)) {
            if (issuerOf(site).isEmpty()) {
                throw new Refusal("Établissement non déclaré : lancer d'abord la commande issuer");
            }
        }
        write(tenant, EventType.ROLE_CHANGE, "exchange_" + o.text("--active") + ":" + to,
                r -> r.saveExchange(tenant, to, o.text("--flow"), o.on("--active")));
        out.println("Relation d'échange " + o.text("--flow") + (o.on("--active") ? " autorisée." : " retirée."));
    }

    private void addRecipient(ApiAdmin.Options o) {
        UUID tenant = o.uuid("--tenant");
        UUID to = o.uuid("--to");
        RecipientRow row = new RecipientRow();
        row.id = UUID.randomUUID();
        row.label = o.text("--label");
        row.institution = o.text("--institution");
        row.flow = o.text("--flow");
        row.recipientTenantId = to;
        row.recipientSubject = account(to, o.text("--login"));
        row.active = true;
        if (issuerOf(tenant).isEmpty()) {
            throw new Refusal("Établissement non déclaré : lancer d'abord la commande issuer");
        }
        write(tenant, EventType.ROLE_CHANGE, "recipient_new:" + row.id, r -> r.insert(row));
        out.println("Destinataire ajouté : " + row.id);
        if (!tenant.equals(to)) {
            out.println("Vers un autre établissement, l'émission exige aussi une relation d'échange (exchange).");
        }
    }

    private void addProtocol(ApiAdmin.Options o) {
        UUID tenant = o.uuid("--tenant");
        ProtocolRow row = new ProtocolRow();
        row.id = UUID.randomUUID();
        row.label = o.text("--label");
        row.laboratoryId = o.uuid("--laboratory");
        row.tokenAllowed = o.on("--token");
        row.active = true;
        require(tenant, r -> r.recipient(row.laboratoryId).filter(l -> "recherche".equals(l.flow)).isPresent(),
                "Laboratoire introuvable dans l'annuaire de recherche");
        write(tenant, EventType.ROLE_CHANGE, "protocol_new:" + row.id, r -> r.insert(row));
        out.println("Protocole ajouté : " + row.id);
    }

    private void capability(ApiAdmin.Options o) {
        UUID tenant = o.uuid("--tenant");
        UUID subject = account(tenant, o.text("--login"));
        if (issuerOf(tenant).isEmpty()) {
            throw new Refusal("Établissement non déclaré : lancer d'abord la commande issuer");
        }
        write(tenant, EventType.ROLE_CHANGE, "capability_" + o.text("--active") + ":" + subject,
                r -> r.saveCapability(tenant, subject, o.text("--capability"), o.on("--active")));
        out.println(o.on("--active") ? "Habilitation donnée." : "Habilitation retirée.");
    }

    // ------------------------------------------------------------------------------------------- journal

    /** Une ligne par chaîne. Une chaîne rompue, un ancrage faux ou un volume illisible : refus à la fin. */
    private void verifyJournals() {
        JournalService journal = new JournalService(sessions, store,
                new AnchorVolumes(new EncryptedFileStore(), System::getProperty), clock);
        int bad = 0;
        for (UUID tenant : sessions.inTransaction(TenantIds.PLATFORM, s -> new AuditRepository_(s).allTenants())) {
            try {
                VerificationReport report = journal.verify(tenant, actor());
                out.println(tenant + " : " + (report.ok() ? "intègre" : "ANOMALIE") + ", " + report.entriesChecked()
                        + " entrées, " + report.anchorsChecked() + " ancrages");
                report.problems().stream().limit(20).forEach(p -> out.println("  " + p.kind()
                        + (p.seq() < 0 ? "" : ", entrée " + p.seq()) + " : " + p.detail()));
                bad += report.ok() ? 0 : 1;
            } catch (RuntimeException e) {
                out.println(tenant + " : VÉRIFICATION IMPOSSIBLE (" + e.getClass().getSimpleName() + ")");
                bad++;
            }
        }
        if (bad > 0) {
            throw new JournalAnomaly(bad);
        }
    }

    // ------------------------------------------------------------------------------------------- KEK

    /**
     * Nouvelle KEK. Le magasin est écrit avant la base : un kid actif a toujours sa KEK. Un échec en base laisse une
     * KEK sans numéro enregistré, donc jamais utilisée ; le numéro n'est pas réattribué.
     */
    private void newKey(UUID tenant) {
        if (issuerOf(tenant).isEmpty()) {
            throw new Refusal("Établissement non déclaré : lancer d'abord la commande issuer");
        }
        int kid = sessions.inTransaction(tenant, s -> new KeyRepository_(s).nextKid());
        audit(tenant, EventType.KEY_REGISTRY_CHANGE, "kek_new:" + kid);
        NewKek created = NewKek.generate(kid);
        store.add(Map.of(kid, created.kek()));
        Instant now = clock.instant();
        Optional<Integer> previous = sessions.inTransaction(tenant, s -> {
            KeyRepository keys = new KeyRepository_(s);
            Optional<Integer> old = keys.activeKek().map(k -> k.kid);
            old.ifPresent(k -> {
                keys.retireKek(k, now);
                keys.endValidity(k, now);
            });
            KekKeyRow row = new KekKeyRow();
            row.kid = kid;
            row.status = "active";
            keys.insert(row);
            keys.insert(publicKey(kid, "signature_w", created.signature(), now));
            keys.insert(publicKey(kid, "ancrage_journal", created.anchor(), now));
            return old;
        });
        out.println("KEK créée : kid " + kid + " actif."
                + previous.map(k -> " Le kid " + k + " ne sert plus qu'à lire et à vérifier.").orElse(""));
        out.println("À faire maintenant : key-export, puis garder le fichier et sa phrase de passe hors du serveur.");
    }

    private void keys(UUID tenant) {
        List<KekKeyRow> rows = sessions.inTransaction(tenant, s -> new KeyRepository_(s).keks());
        SortedMap<Integer, SecretKey> present = store.all();
        int bad = 0;
        for (KekKeyRow row : rows) {
            boolean good = matchesRegistry(row.kid, present.get(row.kid));
            bad += good ? 0 : 1;
            out.println("kid " + row.kid + " : " + (row.status.equals("active") ? "actif" : "retiré")
                    + (good ? ", KEK conforme au registre" : ", KEK ABSENTE OU DIFFÉRENTE : lancer key-restore"));
        }
        if (rows.isEmpty() || bad > 0) {
            throw new Refusal(rows.isEmpty() ? "Aucune KEK pour cet établissement" : "Contrôle des KEK en échec");
        }
    }

    private void export(Path file) {
        SortedMap<Integer, SecretKey> keks = store.all();
        if (keks.isEmpty()) {
            throw new Refusal("Aucune KEK dans le magasin");
        }
        if (Files.exists(file)) {
            throw new Refusal("Le fichier existe déjà : il n'est pas remplacé");
        }
        char[] first = passphrase("Phrase de passe de l'export (" + KekArchive.MIN_PASSPHRASE + " caractères au moins) : ");
        char[] second = passphrase("La même, une seconde fois : ");
        try {
            if (!Arrays.equals(first, second)) {
                throw new Refusal("Saisies différentes");
            }
            if (!KekArchive.acceptable(first)) {
                throw new Refusal("Phrase de passe trop courte ou trop longue");
            }
            byte[] archive = KekArchive.seal(keks, first);
            // Relu avant d'être annoncé : un export illisible ne sert à rien.
            if (!KekArchive.open(archive, second).keySet().equals(keks.keySet())) {
                throw new Refusal("Relecture de l'export en échec");
            }
            audit(TenantIds.PLATFORM, EventType.KEY_REGISTRY_CHANGE, "kek_export");
            OwnerOnlyFiles.writeNew(file, archive);
            out.println("Export écrit : " + keks.size() + " KEK, kid " + keks.keySet() + ".");
            out.println("À faire : copier le fichier hors du serveur, garder la phrase de passe ailleurs que le fichier, "
                    + "puis supprimer le fichier du serveur.");
        } finally {
            Arrays.fill(first, '\0');
            Arrays.fill(second, '\0');
        }
    }

    private void restore(Path file) {
        byte[] archive;
        // Lecture bornée : le fichier peut grandir après la lecture de sa taille.
        try (InputStream in = Files.newInputStream(file)) {
            archive = in.readNBytes(KekArchive.MAX_BYTES + 1);
        } catch (IOException e) {
            throw new Refusal("Fichier de l'export illisible");
        }
        if (archive.length > KekArchive.MAX_BYTES) {
            throw new Refusal("Archive refusée : fichier trop grand");
        }
        char[] passphrase = passphrase("Phrase de passe de l'export : ");
        try {
            SortedMap<Integer, SecretKey> keks = KekArchive.open(archive, passphrase);
            for (Map.Entry<Integer, SecretKey> e : keks.entrySet()) {
                if (!matchesRegistry(e.getKey(), e.getValue())) {
                    throw new Refusal("KEK sans clé publique correspondante au registre : restaurer d'abord la base");
                }
            }
            audit(TenantIds.PLATFORM, EventType.KEY_REGISTRY_CHANGE, "kek_restore");
            out.println("Restauration : " + store.add(keks) + " KEK ajoutées sur " + keks.size()
                    + ", toutes conformes au registre.");
        } catch (IllegalArgumentException e) {
            throw new Refusal(e.getMessage());
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    /** Vrai si la clé publique de W dérivée de cette KEK est celle du registre pour ce kid. */
    private boolean matchesRegistry(int kid, SecretKey kek) {
        if (kek == null) {
            return false;
        }
        byte[] derived = Ed25519.rawPublicKey(NewKek.crypto(kid, kek).publicKey(kid));
        return sessions.inTransaction(TenantIds.PLATFORM, s -> new KeyRepository_(s).lookup(kid))
                .filter(row -> Arrays.equals(row.publicKey(), derived)).isPresent();
    }

    private static SigningKeyRow publicKey(int kid, String usage, byte[] raw, Instant from) {
        SigningKeyRow row = new SigningKeyRow();
        row.kid = kid;
        row.usage = usage;
        row.publicKey = raw;
        // W date une émission à la seconde entière : une clé plus précise refuserait celles de sa première seconde.
        row.validFrom = from.truncatedTo(ChronoUnit.SECONDS);
        return row;
    }

    // ------------------------------------------------------------------------------------------- aides

    private char[] passphrase(String prompt) {
        char[] value = secrets.apply(prompt);
        if (value == null) {
            throw new Refusal("Saisie interrompue");
        }
        return value;
    }

    private Optional<TenantIssuerRow> issuerOf(UUID tenant) {
        return sessions.inTransaction(tenant, s -> new KeyRepository_(s).issuer(tenant));
    }

    private UUID account(UUID tenant, String login) {
        return sessions.inTransaction(tenant, s -> new DirectoryRepository_(s).account(login))
                .orElseThrow(() -> new Refusal("Compte introuvable dans cet établissement"));
    }

    private void require(UUID tenant, Function<DirectoryRepository, Boolean> condition, String refusal) {
        if (!sessions.inTransaction(tenant, s -> condition.apply(new DirectoryRepository_(s)))) {
            throw new Refusal(refusal);
        }
    }

    private void write(UUID tenant, EventType type, String resource, Consumer<DirectoryRepository> change) {
        audit(tenant, type, resource);
        sessions.inTransaction(tenant, s -> {
            change.accept(new DirectoryRepository_(s));
            return null;
        });
    }

    private static String actor() {
        String user = System.getProperty("user.name", "");
        return SAFE_USER.matcher(user).matches() ? "cli:" + user : "cli";
    }

    /** Écrit d'abord : un refus de la chaîne arrête tout. Les alertes (A5) sont inscrites dans la même chaîne. */
    private void audit(UUID tenant, EventType type, String resource) {
        try {
            new AuditLog(new PostgresAuditStore(sessions, tenant), new AlertEngine(), alert -> { })
                    .append(new AuditEvent(clock.instant(), type, actor(), resource, Result.SUCCESS, "none"));
        } catch (AuditException e) {
            throw new Refusal("Audit impossible");
        }
    }
}
