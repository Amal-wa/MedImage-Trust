package tn.medimagetrust.store;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.data.DataSessions;

import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Registres métier d'api sur PostgreSQL 18 (schéma posé par Flyway, comptes de test aux droits de production) :
 * validation des entités, isolement par tenant (filtre Hibernate et sécurité au niveau des lignes), date d'émission
 * posée par la base, absence de droit {@code DELETE}, livraison par {@code livrer_copie}, genèse de la chaîne d'audit
 * (historique à zéro pour le tenant hérité, {@code audit_genesis} sinon).
 */
@Tag("postgres")
@DisplayName("Registres d'api sur PostgreSQL : entités, tenants, droits, livraison, genèse")
class ApiRegistresPostgresTest {

    private static final Map<String, String> VALIDATE = Map.of("hibernate.hbm2ddl.auto", "validate",
            "jakarta.persistence.schema-generation.database.action", "validate",
            "hibernate.boot.allow_jdbc_metadata_access", "true");

    private static final UUID SPECIALISTE_R = UUID.fromString("a0000000-0000-4000-8000-000000000001");

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory api;
    private static EntityManagerFactory audit;
    private static UUID tenantE;
    private static UUID tenantR;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        api = unit(ApiPersistence.UNIT, ApiPersistence.ENTITIES, "api", Map.of());
        audit = unit(ApiPersistence.AUDIT_UNIT, ApiPersistence.AUDIT_ENTITIES, "audit", Map.of());
        tenantE = UUID.randomUUID();
        tenantR = UUID.randomUUID();
        try (Connection c = db.admin()) {
            exec(c, "INSERT INTO tenant (id, name) VALUES (?, 'it-emetteur'), (?, 'it-destinataire')", tenantE, tenantR);
            exec(c, "INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (?, ?, "
                    + "'it.specialiste', '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) || '$' || repeat('A', 43),"
                    + " ARRAY['specialiste'], 'ETAB-R')", SPECIALISTE_R, tenantR);
            exec(c, "INSERT INTO etablissement (tenant_id, issuer_id, libelle) VALUES (?, 2001, 'Etab E'), "
                    + "(?, 2002, 'Etab R')", tenantE, tenantR);
        }
    }

    private static EntityManagerFactory unit(String name, List<Class<?>> entities, String role,
                                             Map<String, String> overrides) {
        var c = ApiPersistence.configuration(name, entities)
                .jdbcUrl(db.jdbcUrl())
                .jdbcCredentials(db.user(role), db.password())
                .property("hibernate.connection.pool_size", "4");
        overrides.forEach(c::property);
        return c.createEntityManagerFactory();
    }

    private static void exec(Connection c, String sql, Object... params) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) {
                ps.setObject(i + 1, params[i]);
            }
            ps.execute();
        }
    }

    @AfterAll
    static void close() throws Exception {
        for (EntityManagerFactory emf : new EntityManagerFactory[] {api, audit}) {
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

    private static DataSessions sessions() {
        return new DataSessions(() -> api);
    }

    private static byte[] sha256(String s) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static ImageEntity image(UUID id) throws Exception {
        return new ImageEntity(id, sha256(id.toString()), Modalite.CR.code(), 512, 512, (short) 12, (short) 0,
                (short) 10, EtatImage.MARQUABLE.code(), null, 40, (short) 4, sha256("masque"), 1, UUID.randomUUID());
    }

    @Test
    @DisplayName("Unités api et audit : toutes les entités valident contre le schéma (comptes de production)")
    void entitiesMatchSchema() {
        try (EntityManagerFactory emf = unit(ApiPersistence.UNIT, ApiPersistence.ENTITIES, "api", VALIDATE)) {
            assertNotNull(emf.getMetamodel());
        }
        try (EntityManagerFactory emf = unit(ApiPersistence.AUDIT_UNIT, ApiPersistence.AUDIT_ENTITIES, "audit",
                VALIDATE)) {
            assertNotNull(emf.getMetamodel());
        }
    }

    @Test
    @DisplayName("Image : écrite et relue dans son tenant, invisible d'un autre tenant")
    void imageIsolatedByTenant() throws Exception {
        UUID id = UUID.randomUUID();
        ImageEntity img = image(id);
        sessions().inTransaction(tenantE, s -> {
            new ApiRepository_(s).insert(img);
            return null;
        });
        ImageEntity lue = sessions().inTransaction(tenantE, s -> new ApiRepository_(s).image(id).orElseThrow());
        assertEquals(tenantE, lue.tenantId());
        assertArrayEquals(img.sha256(), lue.sha256());
        assertNotNull(lue.importeeLe(), "date posée par la base");
        assertFalse(sessions().inTransaction(tenantR, s -> new ApiRepository_(s).image(id)).isPresent(),
                "un autre tenant ne voit pas l'image");
        assertEquals(Integer.valueOf(1), sessions().inTransaction(tenantE,
                s -> new ApiRepository_(s).changerEtatImage(id, EtatImage.NON_MARQUABLE.code(),
                        MotifNonMarquable.RONI_REFUSEE.code())));
        assertEquals(Integer.valueOf(0), sessions().inTransaction(tenantR,
                s -> new ApiRepository_(s).changerEtatImage(id, EtatImage.MARQUABLE.code(), null)),
                "un autre tenant ne modifie pas l'image");
    }

    @Test
    @DisplayName("Compte d'api : aucun DELETE sur les registres")
    void apiCannotDelete() {
        RuntimeException e = assertThrows(RuntimeException.class, () -> sessions().inTransaction(tenantE,
                s -> s.createMutationQuery("delete from Image").executeUpdate()));
        assertTrue(chain(e).contains("42501") || chain(e).toLowerCase(java.util.Locale.ROOT).contains("permission"),
                "refus par les droits SQL");
    }

    private static String chain(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable x = t; x != null; x = x.getCause()) {
            sb.append(x.getMessage()).append(' ');
            if (x instanceof SQLException sql) {
                sb.append(sql.getSQLState()).append(' ');
            }
        }
        return sb.toString();
    }

    @Test
    @DisplayName("Émission : issued_at posé par la base, à la seconde ; livraison au destinataire par livrer_copie")
    void emissionAndDelivery() throws Exception {
        UUID imageId = UUID.randomUUID();
        UUID destId = UUID.randomUUID();
        UUID emissionId = UUID.randomUUID();
        ImageEntity img = image(imageId);
        Instant avant = Instant.now().minusSeconds(2);
        sessions().inTransaction(tenantE, s -> {
            ApiRepository r = new ApiRepository_(s);
            r.insert(img);
            r.insert(new DestinataireEntity(destId, tenantR, SPECIALISTE_R, Flux.CLINIQUE.code(), "Dr R",
                    "Etab R", true));
            r.insert(new EmissionEntity(emissionId, imageId, destId, Flux.CLINIQUE.code(), EtatEmission.EN_COURS.code(),
                    null, 7, (short) 1, (short) 10, img.maskDigest(), "1.2.826.0.1.3680043.10.1", img.sha256(), false,
                    UUID.randomUUID()));
            return null;
        });
        EmissionEntity e = sessions().inTransaction(tenantE, s -> new ApiRepository_(s).emission(emissionId)
                .orElseThrow());
        assertNotNull(e.issuedAt());
        assertEquals(0, e.issuedAt().getNano(), "issued_at à la seconde (charge W en secondes)");
        assertTrue(Duration.between(avant, e.issuedAt()).toSeconds() < 60);

        UUID livre = sessions().inTransaction(tenantE, s -> {
            ApiRepository r = new ApiRepository_(s);
            assertEquals(tenantR, r.tenantDestinataire(emissionId).orElseThrow());
            UUID t = r.livrerCopie(emissionId, 3);
            assertEquals(1, r.terminerEmission(emissionId, EtatEmission.EMISE.code(), null));
            return t;
        });
        assertEquals(tenantR, livre);
        CopieRecueEntity copie = sessions().inTransaction(tenantR, s -> new ApiRepository_(s).copieRecue(emissionId)
                .orElseThrow());
        assertEquals(tenantE, copie.emetteurTenant());
        assertEquals("Etab E", copie.etablissementEmetteur());
        assertEquals(2001, copie.issuerId());
        assertEquals(e.issuedAt(), copie.issuedAt());
        assertFalse(sessions().inTransaction(tenantE, s -> new ApiRepository_(s).copieRecue(emissionId)).isPresent(),
                "la copie reçue n'est visible que du destinataire");
        assertEquals(Integer.valueOf(0), sessions().inTransaction(tenantE,
                s -> new ApiRepository_(s).terminerEmission(emissionId, EtatEmission.ANNULEE.code(), null)),
                "un seul passage à un état final");
    }

    @Test
    @DisplayName("Service d'audit : paramètres lus, alertes écrites ; aucune image visible")
    void auditUnitRights() {
        DataSessions s = new DataSessions(() -> audit);
        assertFalse(s.inTransaction(tenantE, x -> new ApiRepository_(x).parametre(ParametreCle.SEUIL_A4.code()))
                .isPresent());
        assertThrows(RuntimeException.class, () -> s.inTransaction(tenantE,
                x -> x.createSelectionQuery("from Image", ImageEntity.class).getResultList()),
                "le compte d'audit ne lit pas les images");
    }

    @Test
    @DisplayName("Genèse : chaîne historique à zéro pour le tenant hérité, audit_genesis(tenant) sinon")
    void genesis() throws Exception {
        try (Connection c = db.admin()) {
            // Base neuve : le tenant par défaut n'a pas de chaîne historique (legacy_chain = false, V2). Le cas
            // historique est couvert par 003_api_metier_test.sql (base où 001 et 002 ont écrit une chaîne).
            UUID d = db.defaultTenant();
            assertArrayEquals(query(c, "SELECT audit_genesis(?)", d), query(c, "SELECT audit_chain_genesis(?)", d));
            exec(c, "UPDATE tenant SET legacy_chain = true WHERE id = ?", d);
            assertArrayEquals(new byte[32], query(c, "SELECT audit_chain_genesis(?)", d), "chaîne historique : zéros");
            byte[] normal = query(c, "SELECT audit_chain_genesis(?)", tenantE);
            assertArrayEquals(query(c, "SELECT audit_genesis(?)", tenantE), normal);
            assertFalse(HexFormat.of().formatHex(normal).equals("0".repeat(64)));
            assertThrows(SQLException.class, () -> query(c, "SELECT audit_chain_genesis(?)", UUID.randomUUID()),
                    "tenant inconnu refusé");
        }
    }

    private static byte[] query(Connection c, String sql, UUID tenant) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setObject(1, tenant);
            try (ResultSet rs = ps.executeQuery()) {
                rs.next();
                return rs.getBytes(1);
            }
        }
    }
}
