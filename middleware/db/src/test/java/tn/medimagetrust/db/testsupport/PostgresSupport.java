package tn.medimagetrust.db.testsupport;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.junit.jupiter.api.Assumptions;
import org.postgresql.ds.PGSimpleDataSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import tn.medimagetrust.db.DbMigrate;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Base PostgreSQL 18 pour les tests d'intégration JDBC d'api et d'iam (groupe {@code postgres}, job « iam (PostgreSQL) »).
 * Classe de test du module db, partagée par son jar de tests ({@code test-jar}) : jamais dans un WAR.
 *
 * <ul>
 *   <li>Si {@code MEDIMAGE_TEST_PG_URL} est défini (URL JDBC d'un superutilisateur d'une grappe jetable), elle est
 *       utilisée ;</li>
 *   <li>sinon, si Docker répond, un conteneur {@code postgres:18} est démarré par Testcontainers ;</li>
 *   <li>sinon, les tests sont <b>sautés avec un message</b> (jamais réussis en silence).</li>
 * </ul>
 *
 * <p>Chaque classe de test a sa base neuve, préparée <b>comme en production</b>
 * ({@code scripts/prod/bootstrap-postgres.sh}) : rôles de {@code middleware/db/roles.conf}, base possédée par un
 * propriétaire des migrations sans attribut particulier ({@code NOSUPERUSER}, sans {@code CREATEROLE}), droits de
 * {@code PUBLIC} retirés sur la base et le schéma. Le schéma est ensuite appliqué <b>par Flyway</b>, avec ce
 * propriétaire et la configuration de l'outil de migration ({@link DbMigrate#configuration(Path)} : mêmes dossiers,
 * même {@code middleware/db/flyway.conf}, même lecture que la CI et le déploiement) : aucun fichier SQL n'est lu à la
 * main. Les comptes de connexion de test ont les appartenances des comptes de production ({@code connexion} de
 * {@code roles.conf}) et des mots de passe tirés à l'exécution. Le propriétaire des migrations garde ici sa connexion
 * et ses rôles propriétaires, comme pendant la fenêtre de migration de production ; l'état de repos (sans connexion,
 * sans appartenance) est vérifié par {@code scripts/ci/db-window-test.sh}.</p>
 */
public final class PostgresSupport implements AutoCloseable {

    /** Racine du dépôt : surefire travaille dans le dossier du module (api ou iam). */
    public static final Path ROOT = Path.of("..", "..");
    /** Configuration Flyway commune (tests, CI, prod). */
    static final Path FLYWAY_CONF = ROOT.resolve(DbMigrate.CONF);
    /** Liste des rôles commune (tests, prod). */
    static final Path ROLES_CONF = Path.of("..", "db", "roles.conf");
    /** Dossiers des migrations : une seule base, numéros de version uniques sur les deux dossiers. */
    public static final List<Path> MIGRATIONS = DbMigrate.MIGRATION_DIRS.stream().map(ROOT::resolve).toList();

    /** Rôle de test → compte de production dont il prend les appartenances ({@code aucun} : aucune). */
    private static final Map<String, String> PRODUCTION_LOGIN = Map.of(
            "iam", "medimage_iam", "api", "medimage_api", "admin", "medimage_admin");
    private static final String[] TEST_ROLES = {"iam", "api", "admin", "aucun"};

    /** Attributs des comptes de connexion, comme en production. */
    private static final String LOGIN_ATTRIBUTES = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION";

    private static PostgreSQLContainer<?> container;

    private final String adminUrl;
    private final String adminUser;
    private final String adminPassword;
    private final String database;
    private final String suffix;
    private final String rolePassword;
    private final MigrateResult migration;

    private PostgresSupport(String adminUrl, String adminUser, String adminPassword) throws SQLException {
        this.adminUrl = adminUrl;
        this.adminUser = adminUser;
        this.adminPassword = adminPassword;
        byte[] r = new byte[18];
        SecureRandom random = new SecureRandom();
        random.nextBytes(r);
        this.rolePassword = Base64.getUrlEncoder().withoutPadding().encodeToString(r);
        byte[] s = new byte[6];
        random.nextBytes(s);
        this.suffix = HexFormat.of().formatHex(s);
        this.database = "medimage_it_" + suffix;
        Roles roles = Roles.load(ROLES_CONF);
        String owner = owner();
        try (Connection c = DriverManager.getConnection(adminUrl, adminUser, adminPassword);
             Statement st = c.createStatement()) {
            createRole(c, owner, rolePassword);
            st.execute(serverQuoted(c, "CREATE DATABASE %I OWNER %I", database, owner));
        }
        try (Connection c = DriverManager.getConnection(urlFor(database), adminUser, adminPassword)) {
            prepareDatabase(c, roles, owner);
        }
        // jdbcUrl(), sans les paramètres de l'URL d'administration : sinon « ?user=postgres » migrerait en superutilisateur.
        this.migration = flyway(jdbcUrl(), owner, rolePassword).migrate();
    }

    /**
     * Préparation de la base, dans l'ordre de {@code bootstrap-postgres.sh} : droits de {@code PUBLIC} retirés, rôles
     * NOLOGIN des migrations (créés s'ils manquent, droit sur le schéma, appartenance du propriétaire), comptes de
     * connexion de test, droit {@code CONNECT}.
     */
    private void prepareDatabase(Connection c, Roles roles, String owner) throws SQLException {
        quoted(c, "REVOKE ALL ON DATABASE %I FROM PUBLIC", database);
        try (Statement st = c.createStatement()) {
            st.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC");
        }
        quoted(c, "ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON TABLES FROM PUBLIC", owner);
        quoted(c, "ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON SEQUENCES FROM PUBLIC", owner);
        for (Roles.Group g : roles.groups()) {
            quoted(c, "DO $q$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %L) THEN "
                    + "CREATE ROLE %I NOLOGIN; END IF; END $q$", g.name(), g.name());
            quoted(c, g.create() ? "GRANT USAGE, CREATE ON SCHEMA public TO %I" : "GRANT USAGE ON SCHEMA public TO %I",
                    g.name());
            if (g.ownerMember()) {
                quoted(c, "GRANT %I TO %I", g.name(), owner);
            }
        }
        quoted(c, "GRANT CONNECT ON DATABASE %I TO %I", database, owner);
        for (String prefix : TEST_ROLES) {
            String name = user(prefix);
            createRole(c, name, rolePassword);
            quoted(c, "GRANT CONNECT ON DATABASE %I TO %I", database, name);
            String production = PRODUCTION_LOGIN.get(prefix);
            for (String member : production == null ? List.<String>of() : roles.memberships(production)) {
                quoted(c, "GRANT %I TO %I", member, name);
            }
        }
    }

    /**
     * Flyway sur la base {@code url} avec le compte {@code user} : configuration de l'outil de migration
     * ({@link DbMigrate#configuration(Path)} : dossiers {@link #MIGRATIONS}, {@link #FLYWAY_CONF}), la même qu'en CI
     * et en prod.
     */
    public static Flyway flyway(String url, String user, String password) {
        return DbMigrate.configuration(ROOT).dataSource(url, user, password).load();
    }

    /** Clés {@code flyway.*} de {@link #FLYWAY_CONF}, lues par l'outil de migration. */
    public static Map<String, String> flywayConf() {
        return DbMigrate.readConf(FLYWAY_CONF);
    }

    /**
     * Commande dont les identifiants sont cités par le serveur ({@code format} avec {@code %I}) : modèle constant et
     * identifiants passent en paramètres liés, aucun identifiant n'entre dans le texte SQL côté client.
     * Sert aux commandes interdites dans un bloc {@code DO} ({@code CREATE DATABASE}, {@code DROP DATABASE}).
     */
    private static String serverQuoted(Connection c, String template, String... identifiers) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement("SELECT format(?::text, VARIADIC ?::text[])")) {
            ps.setString(1, template);
            ps.setArray(2, c.createArrayOf("text", identifiers));
            try (java.sql.ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new SQLException("format() sans résultat");
                }
                return rs.getString(1);
            }
        }
    }

    /** Exécute une commande d'un modèle constant, identifiants cités par le serveur ({@link #serverQuoted}). */
    private static void quoted(Connection c, String template, String... identifiers) throws SQLException {
        String sql = serverQuoted(c, template, identifiers);
        try (Statement st = c.createStatement()) {
            st.execute(sql);
        }
    }

    /** {@code SET ROLE} sur cette connexion, nom du rôle cité par le serveur. */
    public static void setRole(Connection c, String role) throws SQLException {
        quoted(c, "SET ROLE %I", role);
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
            st.execute("DO $$ BEGIN EXECUTE format('CREATE ROLE %I " + LOGIN_ATTRIBUTES + " PASSWORD %L', "
                    + "current_setting('medimage_it.role'), current_setting('medimage_it.secret')); END $$");
            st.execute("SELECT set_config('medimage_it.secret', '', false)");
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

    /** Source de données d'un rôle de test : {@code iam}, {@code api}, {@code admin} ou {@code aucun}. */
    public PGSimpleDataSource dataSource(String role) {
        PGSimpleDataSource ds = new PGSimpleDataSource();
        ds.setURL(urlFor(database));
        ds.setUser(user(role));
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

    /** Propriétaire des migrations de la base de test (rôle {@code medimage_owner} en production). */
    public String owner() {
        return "owner_it_" + suffix;
    }

    /** Mot de passe des comptes de test (propriétaire compris), tiré à l'exécution. */
    public String password() {
        return rolePassword;
    }

    /** Résultat de la migration Flyway qui a créé le schéma. */
    public MigrateResult migration() {
        return migration;
    }

    /** Tenant par défaut créé par la migration (celui des données antérieures au multi-tenant). */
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
            for (String role : TEST_ROLES) {
                st.execute(serverQuoted(c, "DROP ROLE IF EXISTS %I", user(role)));
            }
            st.execute(serverQuoted(c, "DROP ROLE IF EXISTS %I", owner()));
        }
    }

    /**
     * Rôles de {@code middleware/db/roles.conf} : groupes NOLOGIN des migrations, appartenances des comptes de
     * connexion. Même lecture que {@code scripts/prod/bootstrap-postgres.sh}.
     */
    record Roles(List<Group> groups, Map<String, List<String>> logins) {

        /** Groupe NOLOGIN : droit {@code CREATE} sur le schéma en plus de {@code USAGE}, membre du propriétaire. */
        record Group(String name, boolean create, boolean ownerMember) {
        }

        private static final java.util.regex.Pattern NAME = java.util.regex.Pattern.compile("[a-z_][a-z0-9_]{0,62}");

        static Roles load(Path file) {
            List<String> lines;
            try {
                lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new IllegalStateException("liste des rôles illisible : " + file, e);
            }
            List<Group> groups = new ArrayList<>();
            Map<String, List<String>> logins = new LinkedHashMap<>();
            for (String raw : lines) {
                String line = raw.strip();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] f = line.split("\\s+");
                if (f.length == 4 && f[0].equals("groupe") && name(f[1])
                        && (f[2].equals("USAGE") || f[2].equals("USAGE,CREATE"))
                        && (f[3].equals("oui") || f[3].equals("non"))) {
                    groups.add(new Group(f[1], f[2].equals("USAGE,CREATE"), f[3].equals("oui")));
                } else if (f.length == 3 && f[0].equals("connexion") && name(f[1])) {
                    List<String> members = List.of(f[2].split(","));
                    if (!members.stream().allMatch(Roles::name)) {
                        throw new IllegalStateException("ligne invalide dans " + file + " : " + line);
                    }
                    logins.put(f[1], members);
                } else {
                    throw new IllegalStateException("ligne invalide dans " + file + " : " + line);
                }
            }
            for (List<String> members : logins.values()) {
                for (String m : members) {
                    if (groups.stream().noneMatch(g -> g.name().equals(m))) {
                        throw new IllegalStateException("groupe inconnu dans " + file + " : " + m);
                    }
                }
            }
            return new Roles(List.copyOf(groups), Map.copyOf(logins));
        }

        private static boolean name(String s) {
            return NAME.matcher(s).matches();
        }

        List<String> memberships(String login) {
            List<String> m = logins.get(login);
            if (m == null) {
                throw new IllegalStateException("compte absent de roles.conf : " + login);
            }
            return m;
        }
    }
}
