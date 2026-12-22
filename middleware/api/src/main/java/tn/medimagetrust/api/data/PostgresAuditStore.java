package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import tn.medimagetrust.audit.AuditChain;
import tn.medimagetrust.audit.AuditConflictException;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.AuditException;
import tn.medimagetrust.audit.AuditStore;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.data.DataSessions;

import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;

/**
 * Chaîne d'audit d'un tenant dans PostgreSQL (table {@code audit_log}, partagée avec iam).
 *
 * <p>{@link #appendNext} écrit en <b>une</b> transaction : verrou de la chaîne, lecture de la tête, insertion. Les
 * écrivains d'api, d'iam et de {@code deposit_reception} prennent le même verrou : aucun conflit entre eux. Le
 * déclencheur de la base recalcule le hash et refuse tout écart.</p>
 *
 * <p>Toute erreur lève {@link AuditException}, sans la valeur en cause : l'appelant refuse l'opération.</p>
 */
public final class PostgresAuditStore implements AuditStore {

    private final DataSessions sessions;
    private final UUID tenant;

    public PostgresAuditStore(DataSessions sessions, UUID tenant) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
    }

    @Override
    public AuditEntry appendNext(AuditEvent event) {
        return inChain(repo -> {
            repo.lockChain(tenant);
            List<AuditLogRow> head = repo.latest(Limit.of(1));
            long seq = head.isEmpty() ? 1 : head.getFirst().seq + 1;
            byte[] prev = head.isEmpty() ? repo.genesis() : head.getFirst().entryHash;
            AuditEntry entry = AuditChain.build(seq, event, prev);
            repo.insert(row(entry));
            return entry;
        });
    }

    @Override
    public void append(AuditEntry entry) {
        inChain(repo -> {
            repo.lockChain(tenant);
            repo.insert(row(entry));
            return null;
        });
    }

    @Override
    public byte[] genesis() {
        return inChain(AuditRepository::genesis);
    }

    @Override
    public Optional<AuditEntry> head() {
        return inChain(repo -> repo.latest(Limit.of(1)).stream().findFirst().map(PostgresAuditStore::entry));
    }

    @Override
    public Optional<AuditEntry> first() {
        return inChain(repo -> repo.oldest(Limit.of(1)).stream().findFirst().map(PostgresAuditStore::entry));
    }

    @Override
    public Optional<AuditEntry> get(long seq) {
        return inChain(repo -> repo.entry(seq).map(PostgresAuditStore::entry));
    }

    @Override
    public List<AuditEntry> range(long fromSeq, long toSeq) {
        return toSeq < fromSeq ? List.of()
                : inChain(repo -> repo.range(fromSeq, toSeq).stream().map(PostgresAuditStore::entry).toList());
    }

    private <T> T inChain(Function<AuditRepository, T> work) {
        try {
            return sessions.inTransaction(tenant, s -> work.apply(new AuditRepository_(s)));
        } catch (RuntimeException e) {
            if ("23505".equals(sqlState(e))) {
                throw new AuditConflictException();
            }
            throw new AuditException("Journal indisponible");
        }
    }

    private static String sqlState(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof SQLException sql) {
                return sql.getSQLState();
            }
        }
        return null;
    }

    private static AuditLogRow row(AuditEntry e) {
        AuditLogRow r = new AuditLogRow();
        r.seq = e.seq();
        r.tsMs = e.event().timestamp().toEpochMilli();
        r.type = e.event().type().name();
        r.actor = e.event().actor();
        r.resource = e.event().resource();
        r.result = e.event().result().name();
        r.corr = e.event().correlationId();
        r.digest = e.event().digestHex();
        r.prevHash = e.prevHash();
        r.entryHash = e.entryHash();
        return r;
    }

    private static AuditEntry entry(AuditLogRow r) {
        return new AuditEntry(r.seq, new AuditEvent(Instant.ofEpochMilli(r.tsMs), EventType.valueOf(r.type), r.actor,
                r.resource, Result.valueOf(r.result), r.corr, r.digest), r.prevHash, r.entryHash);
    }
}
