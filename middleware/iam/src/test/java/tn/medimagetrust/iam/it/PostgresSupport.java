package tn.medimagetrust.iam.it;

import org.junit.jupiter.api.Assumptions;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import tn.medimagetrust.common.token.Base64Url;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;

/**
 * Base PostgreSQL 18 pour les tests d'intégration JDBC (groupe {@code postgres}, job « iam (PostgreSQL) »).
 *
 * <ul>
 *   <li>Si {@code MEDIMAGE_TEST_PG_URL} est défini (URL JDBC d'un superutilisateur d'une grappe jetable), elle est
 *       utilisée ;</li>
 *   <li>sinon, si Docker répond, un conteneur {@code postgres:18} est démarré par Testcontainers ;</li>
 *   <li>sinon, les tests sont <b>sautés avec un message</b> (jamais réussis en silence).</li>
 * </ul>
 *
 * <p>Chaque classe de test a sa base neuve ({@code api/db/001_audit_log.sql}, {@code iam/db/001_iam.sql},
 * {@code iam/db/002_iam_stateless.sql}, {@code api/db/002_audit_log_multi_tenant.sql} puis
 * {@code iam/db/003_iam_multi_tenant.sql} : registre des tenants, colonnes {@code tenant_id}, sécurité au niveau des
 * lignes) et ses
 * comptes de connexion, membres des rôles du schéma, avec des mots de passe tirés à l'exécution.</p>
 */
public final class PostgresSupport implements AutoCloseable {

    private static PostgreSQLContainer<?> container;

    private final String adminUrl;
    private final String adminUser;
    private final String adminPassword;
    private final String database;
    private final String suffix;
    private final String rolePassword;

    private PostgresSupport(String adminUrl, String adminUser, String adminPassword) throws SQLException {
        this.adminUrl = adminUrl;
        this.adminUser = adminUser;
        this.adminPassword = adminPassword;
        byte[] r = new byte[18];
        SecureRandom random = new SecureRandom();
        random.nextBytes(r);
        this.rolePassword = Base64Url.encode(r);
        byte[] s = new byte[6];
        random.nextBytes(s);
        this.suffix = java.util.HexFormat.of().formatHex(s);
        this.database = "medimage_it_" + suffix;
        try (Connection c = DriverManager.getConnection(adminUrl, adminUser, adminPassword);
             Statement st = c.createStatement()) {
            st.execute(serverQuoted(c, "CREATE DATABASE %I", database));
        }
        try (Connection c = DriverManager.getConnection(urlFor(database), adminUser, adminPassword);
             Statement st = c.createStatement()) {
            st.execute(read(Path.of("..", "api", "db", "001_audit_log.sql")));
            st.execute(read(Path.of("db", "001_iam.sql")));
            st.execute(read(Path.of("db", "002_iam_stateless.sql")));
            st.execute(read(Path.of("..", "api", "db", "002_audit_log_multi_tenant.sql")));
            st.execute(read(Path.of("db", "003_iam_multi_tenant.sql")));
            String[] prefixes = {"iam", "api", "admin", "aucun"};
            String[][] memberOf = {{"iam_app", "app_role"}, {"revocation_reader"}, {"iam_admin"}, {}};
            for (int i = 0; i < prefixes.length; i++) {
                String name = prefixes[i] + "_it_" + suffix;
                createRole(c, name, rolePassword);
                for (String member : memberOf[i]) {
                    grantRole(c, member, name);
                }
            }
        }
    }

    /**
     * Commande dont l'identifiant est cité par le serveur ({@code format} avec {@code %I}) : modèle constant et
     * identifiant passent en paramètres liés, aucun identifiant n'entre dans le texte SQL côté client.
     * Sert aux commandes interdites dans un bloc {@code DO} ({@code CREATE DATABASE}, {@code DROP DATABASE}).
     */
    private static String serverQuoted(Connection c, String template, String identifier) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT format(?::text, ?::text)")) {
            ps.setString(1, template);
            ps.setString(2, identifier);
            try (java.sql.ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new SQLException("format() sans résultat");
                }
                return rs.getString(1);
            }
        }
    }

    /**
     * {@code CREATE ROLE} sans concaténation : nom et mot de passe passent en paramètres de requête préparée
     * ({@code set_config}), puis le serveur les cite lui-même ({@code format} avec {@code %I} et {@code %L}).
     */
    private static void createRole(Connection c, String name, String password) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT set_config('medimage_it.role', ?, false), set_config('medimage_it.secret', ?, false)")) {
            ps.setString(1, name);
            ps.setString(2, password);
            ps.execute();
        }
        try (Statement st = c.createStatement()) {
            st.execute("DO $$ BEGIN EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', "
                    + "current_setting('medimage_it.role'), current_setting('medimage_it.secret')); END $$");
            st.execute("SELECT set_config('medimage_it.secret', '', false)");
        }
    }

    /** {@code GRANT membre TO rôle}, mêmes règles que {@link #createRole}. */
    private static void grantRole(Connection c, String member, String role) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(
                "SELECT set_config('medimage_it.member', ?, false), set_config('medimage_it.role', ?, false)")) {
            ps.setString(1, member);
            ps.setString(2, role);
            ps.execute();
        }
        try (Statement st = c.createStatement()) {
            st.execute("DO $$ BEGIN EXECUTE format('GRANT %I TO %I', current_setting('medimage_it.member'), "
                    + "current_setting('medimage_it.role')); END $$");
        }
    }

    /** Base neuve, ou test sauté si aucune base PostgreSQL n'est disponible. */
    public static PostgresSupport open() throws SQLException {
        String url = System.getenv("MEDIMAGE_TEST_PG_URL");
        if (url != null && !url.isBlank()) {
            return new PostgresSupport(url, null, null);
        }
        boolean docker;
        try {
            docker = DockerClientFactory.instance().isDockerAvailable();
        } catch (RuntimeException e) {
            docker = false;
        }
        Assumptions.assumeTrue(docker, "Docker absent et MEDIMAGE_TEST_PG_URL non défini : tests PostgreSQL sautés "
                + "(ils tournent dans le job CI « iam (PostgreSQL) »)");
        synchronized (PostgresSupport.class) {
            if (container == null) {
                container = new PostgreSQLContainer<>(DockerImageName.parse("postgres:18")
                        .asCompatibleSubstituteFor("postgres"));
                container.start();
            }
        }
        return new PostgresSupport(container.getJdbcUrl(), container.getUsername(), container.getPassword());
    }

    private String urlFor(String db) {
        // jdbc:postgresql://hôte:port/base?params → même hôte, autre base
        int slash = adminUrl.indexOf('/', "jdbc:postgresql://".length());
        int q = adminUrl.indexOf('?', slash);
        return adminUrl.substring(0, slash + 1) + db + (q < 0 ? "" : adminUrl.substring(q));
    }

    private static String read(Path p) {
        try {
            return Files.readString(p, StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Source de données d'un rôle de test : {@code iam}, {@code api}, {@code admin} ou {@code aucun}. */
    public PGSimpleDataSource dataSource(String role) {
        PGSimpleDataSource ds = new PGSimpleDataSource();
        ds.setURL(urlFor(database));
        ds.setUser(role.toLowerCase(Locale.ROOT) + "_it_" + suffix);
        ds.setPassword(rolePassword);
        return ds;
    }

    /**
     * URL JDBC de la base de test, <b>sans paramètre</b> : les paramètres de l'URL d'administration
     * ({@code MEDIMAGE_TEST_PG_URL}, par exemple {@code user=postgres}) passeraient avant le compte demandé, et les
     * tests de droits tourneraient en superutilisateur.
     */
    public String jdbcUrl() {
        String url = urlFor(database);
        int q = url.indexOf('?');
        return q < 0 ? url : url.substring(0, q);
    }

    /** Compte de connexion d'un rôle de test : {@code iam}, {@code api}, {@code admin} ou {@code aucun}. */
    public String user(String role) {
        return role.toLowerCase(Locale.ROOT) + "_it_" + suffix;
    }

    /** Mot de passe des comptes de test, tiré à l'exécution. */
    public String password() {
        return rolePassword;
    }

    /** Tenant par défaut créé par la migration (celui des données de la phase 2). */
    public java.util.UUID defaultTenant() throws SQLException {
        try (Connection c = admin(); Statement st = c.createStatement();
             java.sql.ResultSet rs = st.executeQuery("SELECT id FROM tenant WHERE legacy_default")) {
            rs.next();
            return rs.getObject(1, java.util.UUID.class);
        }
    }

    /** Connexion superutilisateur à la base de test (contrôles). */
    public Connection admin() throws SQLException {
        return DriverManager.getConnection(urlFor(database), adminUser, adminPassword);
    }

    @Override
    public void close() throws SQLException {
        try (Connection c = DriverManager.getConnection(adminUrl, adminUser, adminPassword);
             Statement st = c.createStatement()) {
            st.execute(serverQuoted(c, "DROP DATABASE IF EXISTS %I WITH (FORCE)", database));
            for (String role : new String[] {"iam", "api", "admin", "aucun"}) {
                st.execute(serverQuoted(c, "DROP ROLE IF EXISTS %I", role + "_it_" + suffix));
            }
        }
    }
}
