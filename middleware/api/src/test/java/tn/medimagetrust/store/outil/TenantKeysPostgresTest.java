package tn.medimagetrust.store.outil;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.security.credential.store.CredentialStore;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.ElytronKeyProvider;
import tn.medimagetrust.store.ApiPersistence;
import tn.medimagetrust.store.ApiRepository_;
import tn.medimagetrust.store.ClePubliqueEntity;
import tn.medimagetrust.store.PostgresSupport;
import tn.medimagetrust.store.UsageCle;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Outil serveur des clés sur PostgreSQL 18 et un vrai magasin Elytron : établissement et clés publiques enregistrés
 * avec le compte d'administration (droits de production), idempotence, rotation, refus.
 */
@Tag("postgres")
@DisplayName("Outil des clés de tenant : KEK dans Elytron, clés publiques en base, rotation")
class TenantKeysPostgresTest {

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory admin;
    private static EntityManagerFactory api;

    @TempDir
    Path dir;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        admin = unit("admin");
        api = unit("api");
    }

    private static EntityManagerFactory unit(String role) {
        return ApiPersistence.configuration(ApiPersistence.UNIT, ApiPersistence.ENTITIES).jdbcUrl(db.jdbcUrl())
                .jdbcCredentials(db.user(role), db.password()).property("hibernate.connection.pool_size", "2")
                .createEntityManagerFactory();
    }

    @AfterAll
    static void close() throws Exception {
        for (EntityManagerFactory emf : new EntityManagerFactory[] {admin, api}) {
            if (emf != null) {
                emf.close();
            }
        }
        if (db != null) {
            db.close();
        }
    }

    @BeforeEach
    void requireDatabase() {
        Assumptions.assumeTrue(unavailable == null, unavailable);
    }

    private static UUID nouveauTenant() throws Exception {
        UUID t = UUID.randomUUID();
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(
                "INSERT INTO tenant (id, name) VALUES (?, ?)")) {
            ps.setObject(1, t);
            ps.setString(2, "it-" + t.toString().substring(0, 8));
            ps.execute();
        }
        return t;
    }

    private TenantKeys.Options init(UUID t, int issuer) {
        return TenantKeys.options(new String[] {"--jdbc-url", db.jdbcUrl(), "--db-user", db.user("admin"),
                "--db-password-file", dir.resolve("mdp").toString(), "--keys-store", dir.resolve("kek.cs").toString(),
                "--tenant", t.toString(), "--init", "--issuer-id", Integer.toString(issuer),
                "--etablissement", "Etab " + issuer}).orElseThrow();
    }

    private TenantKeys.Options rotate(UUID t) {
        return TenantKeys.options(new String[] {"--jdbc-url", db.jdbcUrl(), "--db-user", db.user("admin"),
                "--db-password-file", dir.resolve("mdp").toString(), "--keys-store", dir.resolve("kek.cs").toString(),
                "--tenant", t.toString(), "--rotate"}).orElseThrow();
    }

    private static List<ClePubliqueEntity> cles(UUID t) {
        return new DataSessions(() -> api).inTransaction(t, s -> new ApiRepository_(s).cles());
    }

    @Test
    @DisplayName("--init : KEK kid 1, établissement, deux clés publiques = clés dérivées de la KEK ; relancé : rien")
    void initIdempotent() throws Exception {
        UUID t = nouveauTenant();
        CredentialStore cs = ElytronKeyProvider.ouvrir(dir.resolve("kek.cs"), true);
        DataSessions s = new DataSessions(() -> admin);
        TenantKeys.Resultat r = TenantKeys.executer(cs, s, init(t, 4101));
        assertEquals(new TenantKeys.Resultat(t, 1, 2, true), r);
        List<ClePubliqueEntity> c = cles(t);
        assertEquals(2, c.size());
        CryptoService crypto = new CryptoService(new ElytronKeyProvider(cs, t));
        ClePubliqueEntity w = c.stream().filter(k -> k.usage().equals(UsageCle.SIGNATURE_W.code())).findFirst()
                .orElseThrow();
        assertEquals("4101.1.signature_w", w.kidLibelle());
        assertArrayEquals(TenantKeys.brute(crypto.publicKey(1)), w.cle());
        assertTrue(w.propre());
        assertEquals(new TenantKeys.Resultat(t, 1, 0, false), TenantKeys.executer(cs, s, init(t, 4101)));
        assertThrows(IllegalStateException.class, () -> TenantKeys.executer(cs, s, init(t, 4102)),
                "établissement déjà enregistré autrement");
    }

    @Test
    @DisplayName("--rotate : kid 2, clés du kid 1 remplacées mais gardées ; tenant sans --init refusé")
    void rotation() throws Exception {
        UUID t = nouveauTenant();
        CredentialStore cs = ElytronKeyProvider.ouvrir(dir.resolve("kek.cs"), true);
        DataSessions s = new DataSessions(() -> admin);
        assertThrows(IllegalStateException.class, () -> TenantKeys.executer(cs, s, rotate(t)));
        TenantKeys.executer(cs, s, init(t, 4201));
        assertEquals(new TenantKeys.Resultat(t, 2, 2, true), TenantKeys.executer(cs, s, rotate(t)));
        Map<String, String> statuts = new java.util.HashMap<>();
        cles(t).forEach(k -> statuts.put(k.kidLibelle(), k.statut()));
        assertEquals("remplacee", statuts.get("4201.1.signature_w"));
        assertEquals("remplacee", statuts.get("4201.1.ancrage_journal"));
        assertEquals("active", statuts.get("4201.2.signature_w"));
        assertEquals(4, statuts.size());
        assertEquals(2, new ElytronKeyProvider(ElytronKeyProvider.ouvrir(dir.resolve("kek.cs"), false), t)
                .activeKid());
        assertFalse(cles(nouveauTenant()).iterator().hasNext(), "un autre tenant ne voit rien");
    }

    @Test
    @DisplayName("--tenant-name : tenant actif résolu par son nom (premier administrateur) ; nom inconnu refusé")
    void parNom() throws Exception {
        UUID t = nouveauTenant();
        CredentialStore cs = ElytronKeyProvider.ouvrir(dir.resolve("kek.cs"), true);
        DataSessions s = new DataSessions(() -> admin);
        String[] args = {"--jdbc-url", db.jdbcUrl(), "--db-user", db.user("admin"), "--db-password-file", "f",
                "--keys-store", "k", "--init", "--issuer-id", "4301", "--etablissement", "Etab N", "--tenant-name"};
        TenantKeys.Options o = TenantKeys.options(concat(args, "it-" + t.toString().substring(0, 8))).orElseThrow();
        assertEquals(t, TenantKeys.executer(cs, s, o).tenant());
        TenantKeys.Options inconnu = TenantKeys.options(concat(args, "it-inconnu")).orElseThrow();
        assertThrows(IllegalStateException.class, () -> TenantKeys.executer(cs, s, inconnu));
    }

    @Test
    @DisplayName("Options : une seule action, tenant canonique, plateforme refusée ; usage affiché")
    void options() {
        String[] base = {"--jdbc-url", "u", "--db-user", "a", "--db-password-file", "f", "--keys-store", "k"};
        assertTrue(TenantKeys.options(concat(base, "--tenant", UUID.randomUUID().toString(), "--rotate")).isPresent());
        assertFalse(TenantKeys.options(concat(base, "--tenant", new UUID(0, 0).toString(), "--rotate")).isPresent());
        assertFalse(TenantKeys.options(concat(base, "--tenant", UUID.randomUUID().toString(), "--rotate", "--init",
                "--issuer-id", "1", "--etablissement", "E")).isPresent());
        assertFalse(TenantKeys.options(concat(base, "--tenant", UUID.randomUUID().toString(), "--init",
                "--issuer-id", "0", "--etablissement", "E")).isPresent());
        StringWriter w = new StringWriter();
        assertEquals(TenantKeys.USAGE, TenantKeys.run(new PrintWriter(w), new String[0]));
        assertTrue(w.toString().startsWith("Usage"));
    }

    private static String[] concat(String[] a, String... b) {
        String[] r = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
