package tn.medimagetrust.api;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.Assumptions;
import tn.medimagetrust.api.cli.AdminRuns;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.PostgresAlertCounters;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.StoreMasks;
import tn.medimagetrust.api.rest.AuditChainSink;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.InMemoryAlertSink;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.db.testsupport.PostgresSupport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/** Plateforme de test : PostgreSQL migré, vrai magasin de KEK, vrais fichiers chiffrés, établissements neufs. */
public final class TestPlatform implements AutoCloseable {

    private final PostgresSupport db;
    private final String unavailable;
    private final EntityManagerFactory unit;
    public final DataSessions api;

    private Path dir;
    private Path data;
    public KekStore keks;

    public TestPlatform() throws Exception {
        PostgresSupport opened = null;
        String reason = null;
        try {
            opened = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            reason = e.getMessage();
        }
        db = opened;
        unavailable = reason;
        unit = db == null ? null : ApiPersistence.open(db.jdbcUrl(), db.user("api"), db.password(),
                Map.of("hibernate.connection.pool_size", "8"));
        api = new DataSessions(() -> unit);
    }

    /** Seconde instance d'api, ou la même après un redémarrage : ses propres connexions, la même base. */
    public record Instance(EntityManagerFactory unit, DataSessions sessions) implements AutoCloseable {
        @Override
        public void close() {
            unit.close();
        }
    }

    public Instance restarted() {
        EntityManagerFactory fresh = ApiPersistence.open(db.jdbcUrl(), db.user("api"), db.password(),
                Map.of("hibernate.connection.pool_size", "8"));
        return new Instance(fresh, new DataSessions(() -> fresh));
    }

    /** Avant chaque test : dossier de données vide et magasin de KEK neuf. */
    public void reset(Path empty) throws Exception {
        Assumptions.assumeTrue(unavailable == null, unavailable);
        dir = empty;
        data = Files.createDirectory(dir.resolve("data"));
        permissions(data, "rwx------");
        Path store = dir.resolve("kek-store.cs");
        StoreMasks.write(store, UUID.randomUUID().toString());
        keks = new KekStore(Map.of(KekStore.PATH_PROPERTY, store.toString())::get, Clock.systemUTC());
    }

    @Override
    public void close() throws Exception {
        if (db != null) {
            unit.close();
            db.close();
        }
    }

    private void permissions(Path path, String mode) throws Exception {
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(mode));
        }
    }

    // ---------------------------------------------------------------------------------------------- établissements

    /** Établissement sans émetteur déclaré ni KEK. */
    public UUID bareSite() throws Exception {
        UUID tenant = UUID.randomUUID();
        sql("INSERT INTO tenant (id, name) VALUES (?, ?)", tenant, "t-" + tenant.toString().substring(0, 13));
        return tenant;
    }

    /** Établissement déclaré, avec sa KEK, par l'outil d'administration. */
    public UUID site() throws Exception {
        UUID tenant = bareSite();
        admin(tenant, "issuer", "--label", "Site");
        admin(tenant, "key-new");
        return tenant;
    }

    /** Commande de l'outil d'administration pour cet établissement. */
    public void admin(UUID tenant, String... command) throws Exception {
        List<String> args = new ArrayList<>(List.of(command));
        args.addAll(List.of("--tenant", tenant.toString()));
        tool(args);
    }

    /** Chaîne de la plateforme vide et KEK de la plateforme neuve, dans le magasin de ce test. */
    public void platformKey() throws Exception {
        sql("SET session_replication_role = replica; DELETE FROM audit_log WHERE tenant_id = ?", TenantIds.PLATFORM);
        tool(List.of("platform-key-new"));
    }

    /** Nouvelle KEK de la plateforme ; la chaîne et l'ancienne clé restent. */
    public void replacePlatformKey() throws Exception {
        tool(List.of("platform-key-new"));
    }

    /** Export hors ligne de toutes les KEK. */
    public void export() throws Exception {
        tool(List.of("key-export", "--file", dir.resolve(UUID.randomUUID() + ".kek").toString()));
    }

    /** Magasin de KEK vide : panne, ou serveur neuf avant la restauration. */
    public void emptyStore() {
        Path store = dir.resolve("vide-" + UUID.randomUUID() + ".cs");
        StoreMasks.write(store, UUID.randomUUID().toString());
        keks = new KekStore(Map.of(KekStore.PATH_PROPERTY, store.toString())::get, Clock.systemUTC());
    }

    private void tool(List<String> command) throws Exception {
        Path pass = dir.resolve("db.pass");
        Files.writeString(pass, db.password() + "\n");
        permissions(pass, "rw-------");
        List<String> args = new ArrayList<>(command);
        args.addAll(List.of("--jdbc-url", db.jdbcUrl(), "--db-user", db.user("admin"),
                "--db-password-file", pass.toString()));
        AdminRuns.run(keks, args.toArray(String[]::new));
    }

    /** Identité sans compte en base : suffit partout, sauf pour recevoir une copie. */
    public static MedImagePrincipal principal(UUID tenant, String role) {
        return principal(UUID.randomUUID(), tenant, role);
    }

    private static MedImagePrincipal principal(UUID subject, UUID tenant, String role) {
        return new MedImagePrincipal(subject.toString(), tenant, Set.of(role), null, null, List.of(), "jti");
    }

    /** Compte en base : peut être inscrit à l'annuaire des destinataires. */
    public MedImagePrincipal account(UUID tenant, String role) throws Exception {
        UUID id = UUID.randomUUID();
        sql("INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (?, ?, ?, "
                + "'$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) || '$' || repeat('A', 43), ARRAY[?], 'T1')",
                id, tenant, login(id), role);
        return principal(id, tenant, role);
    }

    private static String login(UUID account) {
        return "c" + account.toString().substring(0, 12);
    }

    /** Inscrit {@code to} à l'annuaire de {@code from}, avec ou sans relation d'échange ouverte. */
    public UUID recipient(UUID from, MedImagePrincipal to, boolean exchange) throws Exception {
        return recipient(from, to, exchange, "clinique");
    }

    /** Même chose pour le flux donné ({@code clinique} ou {@code recherche}). */
    public UUID recipient(UUID from, MedImagePrincipal to, boolean exchange, String flow) throws Exception {
        String label = "D-" + UUID.randomUUID().toString().substring(0, 8);
        admin(from, "recipient-add", "--to", to.tid().toString(), "--login", login(UUID.fromString(to.sub())),
                "--flow", flow, "--label", label, "--institution", "Site 2");
        if (exchange) {
            exchange(from, to.tid(), flow, true);
        }
        return UUID.fromString(value("SELECT id FROM recipient WHERE tenant_id = ? AND label = ?", from, label));
    }

    /** Protocole de recherche actif du laboratoire {@code recipient} ; rend son identifiant. */
    public UUID protocol(UUID tenant, UUID recipient, boolean token) throws Exception {
        String label = "P-" + UUID.randomUUID().toString().substring(0, 8);
        admin(tenant, "protocol-add", "--laboratory", recipient.toString(), "--label", label, "--token",
                token ? "on" : "off");
        return UUID.fromString(value("SELECT id FROM protocol WHERE tenant_id = ? AND label = ?", tenant, label));
    }

    /** Donne ou retire une habilitation nominative à un compte en base. */
    public void capability(MedImagePrincipal who, String capability, boolean active) throws Exception {
        admin(who.tid(), "capability", "--login", login(UUID.fromString(who.sub())), "--capability", capability,
                "--active", active ? "on" : "off");
    }

    public void exchange(UUID from, UUID to, boolean active) throws Exception {
        exchange(from, to, "clinique", active);
    }

    public void exchange(UUID from, UUID to, String flow, boolean active) throws Exception {
        admin(from, "exchange", "--to", to.toString(), "--flow", flow, "--active", active ? "on" : "off");
    }

    /** Écriture directe, en superutilisateur : préparation de données seulement. */
    public void sql(String sql, Object... values) throws Exception {
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                ps.setObject(i + 1, values[i]);
            }
            ps.executeUpdate();
        }
    }

    /** Première colonne de la première ligne, en texte. */
    public String value(String sql, Object... values) throws Exception {
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                ps.setObject(i + 1, values[i]);
            }
            try (var rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- journal, fichiers

    /** Chaîne d'audit en base, une par établissement, avec ses règles d'alerte. */
    public AuditSink chain() {
        return chain(api);
    }

    /** Même chose par ces connexions : une autre instance d'api, ou la même après un redémarrage. */
    public AuditSink chain(DataSessions sessions) {
        Map<UUID, AuditLog> logs = new ConcurrentHashMap<>();
        return new AuditChainSink(t -> logs.computeIfAbsent(t,
                k -> new AuditLog(new PostgresAuditStore(sessions, k), new AlertEngine(new PostgresAlertCounters(sessions, k)),
                        new InMemoryAlertSink())));
    }

    /** Journal d'un établissement, sans les événements de clés (ni leur alerte) ni de données de référence. */
    public List<String> trail(UUID tenant) {
        return new PostgresAuditStore(api, tenant).range(1, 1000).stream()
                .filter(e -> !Set.of("KEY_REGISTRY_CHANGE", "ROLE_CHANGE").contains(e.event().type().name()))
                .filter(e -> !e.event().resource().matches("A5:(issuer_new|kek_.*|key_revoked.*)"))
                .map(e -> e.event().type() + " " + e.event().resource() + " " + e.event().result()).toList();
    }

    public EncryptedFileStore files() {
        return new EncryptedFileStore(Map.of(EncryptedFileStore.ROOT_PROPERTY, data.toString())::get);
    }

    /** Fichiers réellement présents sur le disque. */
    public List<Path> storedFiles() throws Exception {
        try (Stream<Path> s = Files.walk(data)) {
            return s.filter(Files::isRegularFile).toList();
        }
    }
}
