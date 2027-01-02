package tn.medimagetrust.api.cli;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.DirectoryRepository_;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.data.PostgresKeyRegistry;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.StoreMasks;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.crypto.AesGcm;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.KekArchive;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyStatus;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Outil d'administration d'api avec le compte de production {@code medimage_admin}, et lecture par {@code medimage_api}. */
@Tag("postgres")
@DisplayName("Outil d'administration d'api sur PostgreSQL : KEK, export, restauration, données de référence")
class ApiAdminPostgresTest {

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory unit;
    private static DataSessions api;

    @TempDir
    Path dir;
    private String storePassword;
    private Path passwordFile;

    /** Résultat d'un lancement de l'outil. */
    private record Run(int code, String text) {
    }

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        unit = ApiPersistence.open(db.jdbcUrl(), db.user("api"), db.password(), Map.of());
        api = new DataSessions(() -> unit);
    }

    @AfterAll
    static void close() throws Exception {
        if (db != null) {
            unit.close();
            db.close();
        }
    }

    @BeforeEach
    void prepare() throws Exception {
        Assumptions.assumeTrue(unavailable == null, unavailable);
        storePassword = secret();
        passwordFile = dir.resolve("db.pass");
        Files.writeString(passwordFile, db.password() + "\n");
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(passwordFile, PosixFilePermissions.fromString("rw-------"));
        }
    }

    private static String secret() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    private KekStore store(String file) {
        StoreMasks.write(dir.resolve(file), storePassword);
        return new KekStore(Map.of(KekStore.PATH_PROPERTY, dir.resolve(file).toString())::get, Clock.systemUTC());
    }

    private Run run(KekStore store, List<String> phrases, String... args) {
        List<String> all = new ArrayList<>(List.of(args));
        all.addAll(List.of("--jdbc-url", db.jdbcUrl(), "--db-user", db.user("admin"), "--db-password-file",
                passwordFile.toString()));
        Deque<String> answers = new ArrayDeque<>(phrases);
        StringWriter text = new StringWriter();
        int code = ApiAdmin.run(new PrintWriter(text), p -> answers.isEmpty() ? null : answers.pop().toCharArray(),
                store, all.toArray(String[]::new));
        for (String phrase : phrases) {
            assertFalse(text.toString().contains(phrase), "aucun secret affiché");
        }
        return new Run(code, text.toString());
    }

    private Run ok(KekStore store, String... args) {
        Run r = run(store, List.of(), args);
        assertEquals(ApiAdmin.DONE, r.code(), r.text());
        return r;
    }

    private void refused(KekStore store, String... args) {
        Run r = run(store, List.of(), args);
        assertEquals(ApiAdmin.REFUSED, r.code(), r.text());
    }

    /** Tenant neuf avec un compte ; rend le tenant. */
    private static UUID tenant(String login) throws Exception {
        UUID tenant = UUID.randomUUID();
        try (Connection c = db.admin();
             PreparedStatement t = c.prepareStatement("INSERT INTO tenant (id, name) VALUES (?, ?)");
             PreparedStatement a = c.prepareStatement("INSERT INTO account (id, tenant_id, login, password_phc, roles, "
                     + "etab) VALUES (gen_random_uuid(), ?, ?, '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) "
                     + "|| '$' || repeat('A', 43), ARRAY['chercheur'], 'T1')")) {
            t.setObject(1, tenant);
            t.setString(2, "t-" + tenant.toString().substring(0, 13));
            t.executeUpdate();
            a.setObject(1, tenant);
            a.setString(2, login);
            a.executeUpdate();
        }
        return tenant;
    }

    private UUID ready(KekStore store, String login) throws Exception {
        UUID tenant = tenant(login);
        ok(store, "issuer", "--tenant", tenant.toString(), "--label", "Site " + login);
        ok(store, "key-new", "--tenant", tenant.toString());
        return tenant;
    }

    private static String id(Run r) {
        Matcher m = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}").matcher(r.text());
        assertTrue(m.find(), r.text());
        return m.group();
    }

    private static List<String> trail(UUID tenant) {
        return new PostgresAuditStore(api, tenant).range(1, 1000).stream().map(AuditEntry::event)
                .map(e -> e.type() + " " + e.resource()).toList();
    }

    @Tag("SEC-K05")
    @Test
    @DisplayName("SEC-K05 rotation : une alerte par changement du registre ; nouveau kid actif, ancien kid toujours lisible, clés publiques au registre, audit")
    void keyRotation() throws Exception {
        KekStore store = store("a.p12");
        UUID tenant = tenant("compte-a");
        refused(store, "key-new", "--tenant", tenant.toString()); // pas encore déclaré
        refused(store, "issuer", "--tenant", UUID.randomUUID().toString(), "--label", "x"); // inconnu
        ok(store, "issuer", "--tenant", tenant.toString(), "--label", "Site A");
        refused(store, "issuer", "--tenant", tenant.toString(), "--label", "Site A");
        assertThrows(IllegalStateException.class, () -> new TenantKeyProvider(api, tenant, store).activeKid());

        ok(store, "key-new", "--tenant", tenant.toString());
        TenantKeyProvider keys = new TenantKeyProvider(api, tenant, store);
        int first = keys.activeKid();
        byte[] sealed = new CryptoService(keys).encryptFile(first, new byte[16], new byte[] {1, 2, 3});
        ok(store, "key-new", "--tenant", tenant.toString());
        int second = new TenantKeyProvider(api, tenant, store).activeKid();
        assertTrue(second > first);

        CryptoService crypto = new CryptoService(new TenantKeyProvider(api, tenant, store));
        assertArrayEquals(new byte[] {1, 2, 3}, crypto.decryptFile(first, new byte[16], sealed));
        PostgresKeyRegistry registry = new PostgresKeyRegistry(api, tenant, Clock.systemUTC());
        assertEquals(KeyStatus.EXPIRED, registry.findByKid(first).orElseThrow().status());
        assertEquals(KeyStatus.ACTIVE, registry.findByKid(second).orElseThrow().status());
        assertEquals(crypto.publicKey(second), registry.findByKid(second).orElseThrow().publicKey());
        // Une copie émise dans la seconde où la clé est créée : W porte la seconde entière, la clé doit la couvrir.
        assertEquals(0, registry.findByKid(first).orElseThrow().validFrom().getNano());
        assertEquals(0, registry.findByKid(second).orElseThrow().validFrom().getNano());
        assertTrue(ok(store, "keys", "--tenant", tenant.toString()).text().contains("kid " + second + " : actif"));
        assertEquals(List.of(EventType.KEY_REGISTRY_CHANGE + " issuer_new", "ALERT_RAISED A5:issuer_new",
                EventType.KEY_REGISTRY_CHANGE + " kek_new:" + first, "ALERT_RAISED A5:kek_new." + first,
                EventType.KEY_REGISTRY_CHANGE + " kek_new:" + second, "ALERT_RAISED A5:kek_new." + second), trail(tenant));
    }

    @Test
    @DisplayName("KEK d'un autre établissement : refusée comme un kid inconnu, même présente dans le magasin commun")
    void keysAreTenantBound() throws Exception {
        KekStore store = store("b.p12");
        UUID one = ready(store, "compte-b1");
        UUID two = ready(store, "compte-b2");
        int kid = new TenantKeyProvider(api, one, store).activeKid();
        assertTrue(store.kek(kid).isPresent());
        TenantKeyProvider other = new TenantKeyProvider(api, two, store);
        String expected = assertThrows(IllegalArgumentException.class, () -> other.kek(64_999)).getMessage();
        assertEquals(expected, assertThrows(IllegalArgumentException.class, () -> other.kek(kid)).getMessage());
        assertEquals(expected, assertThrows(IllegalArgumentException.class, () -> other.kek(-1)).getMessage());
    }

    @Tag("SEC-R03")
    @Test
    @DisplayName("Restauration : serveur perdu, magasin neuf, KEK rendues par l'export, ancien fichier de nouveau lisible")
    void exportAndRestore() throws Exception {
        KekStore lost = store("perdu.p12");
        UUID tenant = ready(lost, "compte-c");
        int kid = new TenantKeyProvider(api, tenant, lost).activeKid();
        Path data = Files.createDirectory(dir.resolve("donnees"));
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(data, PosixFilePermissions.fromString("rwx------"));
        }
        EncryptedFileStore files = new EncryptedFileStore(Map.of(EncryptedFileStore.ROOT_PROPERTY,
                data.toString())::get);
        byte[] original = {9, 8, 7, 6};
        UUID file = files.store(new CryptoService(new TenantKeyProvider(api, tenant, lost)), kid, original);

        String export = dir.resolve("export.kek").toString();
        String phrase = secret();
        assertEquals(ApiAdmin.REFUSED, run(lost, List.of(phrase, secret()), "key-export", "--file", export).code());
        assertEquals(ApiAdmin.REFUSED, run(lost, List.of("xq7z", "xq7z"), "key-export", "--file", export).code());
        assertEquals(ApiAdmin.REFUSED, run(lost, List.of(), "key-export", "--file", export).code());
        assertFalse(Files.exists(Path.of(export)));
        assertEquals(ApiAdmin.DONE, run(lost, List.of(phrase, phrase), "key-export", "--file", export).code());
        assertEquals(ApiAdmin.REFUSED, run(lost, List.of(phrase, phrase), "key-export", "--file", export).code(),
                "un export n'est jamais remplacé");

        // Serveur neuf : autre magasin, autre mot de passe de magasin ; base et fichiers restaurés.
        storePassword = secret();
        KekStore fresh = store("neuf.p12");
        refused(fresh, "keys", "--tenant", tenant.toString());
        assertThrows(IllegalStateException.class,
                () -> files.read(new CryptoService(new TenantKeyProvider(api, tenant, fresh)), kid, file));
        assertEquals(ApiAdmin.REFUSED, run(fresh, List.of(secret()), "key-restore", "--file", export).code());
        Path forged = dir.resolve("forge.kek");
        for (byte[] content : new byte[][] {{}, new byte[KekArchive.MAX_BYTES + 1],
                Arrays.copyOf(Files.readAllBytes(Path.of(export)), KekArchive.MAX_BYTES + 1)}) {
            Files.write(forged, content);
            assertEquals(ApiAdmin.REFUSED, run(fresh, List.of(phrase), "key-restore", "--file", forged.toString()).code());
        }
        assertEquals(ApiAdmin.DONE, run(fresh, List.of(phrase), "key-restore", "--file", export).code());
        ok(fresh, "keys", "--tenant", tenant.toString());
        assertArrayEquals(original,
                files.read(new CryptoService(new TenantKeyProvider(api, tenant, fresh)), kid, file));
        assertEquals(ApiAdmin.DONE, run(fresh, List.of(phrase), "key-restore", "--file", export).code(), "idempotent");
        List<String> platform = trail(TenantIds.PLATFORM);
        assertTrue(platform.contains(EventType.KEY_REGISTRY_CHANGE + " kek_export"));
        assertTrue(platform.contains(EventType.KEY_REGISTRY_CHANGE + " kek_restore"));
        assertTrue(platform.containsAll(List.of("ALERT_RAISED A5:kek_export", "ALERT_RAISED A5:kek_restore")));
    }

    @Tag("SEC-R04")
    @Test
    @DisplayName("SEC-R04 : essai de restauration déclaré par l'outil, inscrit dans la chaîne de la plateforme, sans alerte")
    void restoreTested() throws Exception {
        ok(store("r.p12"), "restore-tested");
        assertEquals(EventType.RESTORE_TESTED + " restore", trail(TenantIds.PLATFORM).getLast());
    }

    @Test
    @DisplayName("Date d'export : aucune avant, une par KEK exportée, plateforme comprise ; jamais pour une KEK fausse")
    void exportDates() throws Exception {
        KekStore store = store("h.p12");
        UUID tenant = ready(store, "compte-h");
        ok(store, "platform-key-new");
        String t = tenant.toString();
        assertTrue(ok(store, "keys", "--tenant", t).text().contains("JAMAIS EXPORTÉE"));
        assertTrue(ok(store, "platform-keys").text().contains("JAMAIS EXPORTÉE"));
        String phrase = secret();
        assertEquals(ApiAdmin.REFUSED, run(store, List.of(phrase, secret()), "key-export", "--file",
                dir.resolve("refus.kek").toString()).code());
        assertTrue(ok(store, "keys", "--tenant", t).text().contains("JAMAIS EXPORTÉE"), "export refusé : aucune date");

        String export = dir.resolve("h.kek").toString();
        assertEquals(ApiAdmin.DONE, run(store, List.of(phrase, phrase), "key-export", "--file", export).code());
        assertTrue(ok(store, "keys", "--tenant", t).text().contains("dernier export le "));
        assertTrue(ok(store, "platform-keys").text().contains("dernier export le "));

        ok(store, "platform-key-new");
        String platform = ok(store, "platform-keys").text();
        assertTrue(Pattern.compile("kid \\d+ : retiré, KEK conforme au registre, dernier export le ").matcher(platform).find(), platform);
        assertTrue(Pattern.compile("kid \\d+ : actif, KEK conforme au registre, JAMAIS EXPORTÉE").matcher(platform).find(), platform);

        // KEK de la plateforme restaurée comme les autres sur un serveur neuf.
        String second = dir.resolve("h2.kek").toString();
        assertEquals(ApiAdmin.DONE, run(store, List.of(phrase, phrase), "key-export", "--file", second).code());
        KekStore fresh = store("h3.p12");
        refused(fresh, "platform-keys");
        assertEquals(ApiAdmin.DONE, run(fresh, List.of(phrase), "key-restore", "--file", second).code());
        ok(fresh, "platform-keys");

        UUID other = ready(store, "compte-h2");
        KekStore forged = store("h4.p12");
        forged.add(Map.of(new TenantKeyProvider(api, other, store).activeKid(), AesGcm.generateKey()));
        Run warned = run(forged, List.of(phrase, phrase), "key-export", "--file", dir.resolve("h4.kek").toString());
        assertTrue(warned.text().contains("ATTENTION : 1 KEK"), warned.text());
        assertTrue(ok(store, "keys", "--tenant", other.toString()).text().contains("JAMAIS EXPORTÉE"));
    }

    @Test
    @DisplayName("Date d'export impossible à écrire : fichier retiré, refus")
    void exportNotDated() throws Exception {
        KekStore store = store("i.p12");
        ready(store, "compte-i");
        String phrase = secret();
        Path export = dir.resolve("i.kek");
        sql("REVOKE EXECUTE ON FUNCTION kek_exported(INTEGER[]) FROM api_admin");
        try {
            assertEquals(ApiAdmin.REFUSED, run(store, List.of(phrase, phrase), "key-export", "--file", export.toString()).code());
            assertFalse(Files.exists(export));
        } finally {
            sql("GRANT EXECUTE ON FUNCTION kek_exported(INTEGER[]) TO api_admin");
        }
    }

    private static void sql(String fixed) throws Exception {
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(fixed)) {
            ps.execute();
        }
    }

    @Test
    @DisplayName("Restauration refusée si une KEK ne correspond pas au registre des clés publiques ; rien n'est écrit")
    void restoreChecksRegistry() throws Exception {
        KekStore store = store("d.p12");
        UUID tenant = ready(store, "compte-d");
        int kid = new TenantKeyProvider(api, tenant, store).activeKid();
        KekStore forged = store("faux.p12");
        forged.add(Map.of(kid, AesGcm.generateKey()));
        refused(forged, "keys", "--tenant", tenant.toString());
        String phrase = secret();
        String export = dir.resolve("faux.kek").toString();
        assertEquals(ApiAdmin.DONE, run(forged, List.of(phrase, phrase), "key-export", "--file", export).code());
        KekStore fresh = store("vide.p12");
        assertEquals(ApiAdmin.REFUSED, run(fresh, List.of(phrase), "key-restore", "--file", export).code());
        assertFalse(Files.exists(dir.resolve("vide.p12")));
    }

    @Test
    @DisplayName("Données de référence : écrites par l'outil, lues par api, chaque changement audité (alerte A5)")
    void referenceData() throws Exception {
        KekStore store = store("e.p12");
        UUID from = ready(store, "compte-e1");
        UUID to = ready(store, "compte-e2");
        String t = from.toString();
        ok(store, "second-person", "--tenant", t, "--active", "on");
        ok(store, "policy", "--tenant", t, "--degraded", "on");
        refused(store, "exchange", "--tenant", t, "--to", t, "--flow", "recherche", "--active", "on");
        refused(store, "exchange", "--tenant", t, "--to", tenant("compte-e3").toString(), "--flow", "recherche",
                "--active", "on");
        ok(store, "exchange", "--tenant", t, "--to", to.toString(), "--flow", "recherche", "--active", "on");
        refused(store, "recipient-add", "--tenant", t, "--to", to.toString(), "--login", "inconnu", "--flow",
                "recherche", "--label", "Labo", "--institution", "Site 2");
        String recipient = id(ok(store, "recipient-add", "--tenant", t, "--to", to.toString(), "--login", "compte-e2",
                "--flow", "recherche", "--label", "Labo", "--institution", "Site 2"));
        refused(store, "protocol-add", "--tenant", t, "--laboratory", UUID.randomUUID().toString(), "--label", "P1",
                "--token", "off");
        String protocol = id(ok(store, "protocol-add", "--tenant", t, "--laboratory", recipient, "--label", "P1",
                "--token", "on"));
        refused(store, "capability", "--tenant", t, "--login", "compte-e2", "--capability", "export_recherche",
                "--active", "on"); // compte de l'autre établissement
        ok(store, "capability", "--tenant", t, "--login", "compte-e1", "--capability", "export_recherche", "--active",
                "on");
        api.inTransaction(from, s -> {
            DirectoryRepository_ r = new DirectoryRepository_(s);
            assertTrue(r.policy(from).orElseThrow().degradedEmissionAllowed);
            assertTrue(r.policy(from).orElseThrow().secondPersonRequired, "chaque commande garde l'autre réglage");
            assertEquals(1, r.activeRecipients("recherche").size());
            assertTrue(r.activeProtocols().getFirst().tokenAllowed);
            return null;
        });
        ok(store, "protocol-set", "--tenant", t, "--id", protocol, "--active", "off");
        ok(store, "recipient-set", "--tenant", t, "--id", recipient, "--active", "off");
        refused(store, "recipient-set", "--tenant", to.toString(), "--id", recipient, "--active", "on");
        api.inTransaction(from, s -> {
            DirectoryRepository_ r = new DirectoryRepository_(s);
            assertTrue(r.activeRecipients("recherche").isEmpty() && r.activeProtocols().isEmpty());
            return null;
        });
        List<String> trail = trail(from);
        assertEquals(8, trail.stream().filter(e -> e.startsWith(EventType.ROLE_CHANGE.name())).count(), trail::toString);
        assertTrue(trail.stream().anyMatch(e -> e.startsWith(EventType.ALERT_RAISED.name())));
        assertTrue(trail.stream().noneMatch(e -> e.contains("Labo") || e.contains("compte-e")));
    }

    @Test
    @DisplayName("Copies non marquées : émission dégradée permise par défaut (RM05), réglages indépendants, chaque changement audité")
    void unmarkedPolicies() throws Exception {
        KekStore store = store("g.p12");
        UUID tenant = ready(store, "compte-g");
        String t = tenant.toString();
        ok(store, "unmarked-copies", "--tenant", t, "--accept", "off");
        assertEquals("true|false|true", policies(tenant));
        ok(store, "burned-in", "--tenant", t, "--active", "on");
        assertEquals("true|true|true", policies(tenant));
        ok(store, "policy", "--tenant", t, "--degraded", "off");
        ok(store, "unmarked-copies", "--tenant", t, "--accept", "on");
        assertEquals("false|true|false", policies(tenant));
        ok(store, "burned-in", "--tenant", t, "--active", "off");
        assertEquals("false|false|false", policies(tenant));
        assertEquals(List.of("ROLE_CHANGE policy_unmarked_accept_off", "ROLE_CHANGE policy_burned_in_on",
                "ROLE_CHANGE policy_degraded_off", "ROLE_CHANGE policy_unmarked_accept_on",
                "ROLE_CHANGE policy_burned_in_off"),
                trail(tenant).stream().filter(e -> e.startsWith("ROLE_CHANGE policy_")).toList());
    }

    private static String policies(UUID tenant) throws Exception {
        return api.inTransaction(tenant, s -> {
            var p = new DirectoryRepository_(s).policy(tenant).orElseThrow();
            return p.degradedEmissionAllowed + "|" + p.burnedInEmissionAllowed + "|" + p.rejectUnmarkedCopies;
        });
    }

    @Test
    @DisplayName("journal-verify : toutes les chaînes, résultat inscrit ; une chaîne modifiée suffit à un refus")
    void journalVerify() throws Exception {
        KekStore store = store("store.cs");
        UUID tenant = ready(store, "journal-1");
        Path data = Files.createDirectory(dir.resolve("data"));
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(data, PosixFilePermissions.fromString("rwx------"));
        }
        String before = System.getProperty(EncryptedFileStore.ROOT_PROPERTY);
        System.setProperty(EncryptedFileStore.ROOT_PROPERTY, data.toString());
        try {
            ok(store, "platform-key-new"); // une alerte de la plateforme, quel que soit l'ordre des tests
            Run r = ok(store, "journal-verify");
            assertTrue(r.text().contains(tenant + " : intègre"), r.text());
            assertTrue(r.text().contains(new UUID(0, 0) + " : intègre"), "plateforme comprise");
            assertTrue(r.text().startsWith("Alertes de la plateforme depuis 7 jours, la plus récente d'abord :"), r.text());
            assertTrue(r.text().contains(" A5:platform_kek_new."), r.text());
            assertTrue(trail(tenant).getLast().startsWith("CHAIN_VERIFIED chain:"));
            try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement("SET session_replication_role = replica; "
                    + "UPDATE audit_log SET actor = 'u-faux' WHERE tenant_id = ? AND seq = 1")) {
                ps.setObject(1, tenant);
                ps.executeUpdate();
            }
            Run bad = run(store, List.of(), "journal-verify");
            assertEquals(ApiAdmin.REFUSED, bad.code());
            assertTrue(bad.text().contains(tenant + " : ANOMALIE") && bad.text().contains("HASH_MISMATCH, entrée 1"), bad.text());
            assertFalse(bad.text().contains("u-faux"));
        } finally {
            if (before == null) {
                System.clearProperty(EncryptedFileStore.ROOT_PROPERTY);
            } else {
                System.setProperty(EncryptedFileStore.ROOT_PROPERTY, before);
            }
        }
    }

    @Test
    @DisplayName("Compte de base d'api à la place du compte d'administration : refus, magasin inchangé")
    void wrongDatabaseAccount() throws Exception {
        KekStore store = store("f.p12");
        UUID tenant = ready(store, "compte-f");
        int before = store.all().size();
        StringWriter text = new StringWriter();
        assertEquals(ApiAdmin.REFUSED, ApiAdmin.run(new PrintWriter(text), p -> null, store, new String[] {"key-new",
                "--tenant", tenant.toString(), "--jdbc-url", db.jdbcUrl(), "--db-user", db.user("api"),
                "--db-password-file", passwordFile.toString()}));
        assertEquals(before, store.all().size());
        assertFalse(text.toString().contains(db.password()));
    }
}
