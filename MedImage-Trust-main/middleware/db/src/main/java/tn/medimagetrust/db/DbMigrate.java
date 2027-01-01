package tn.medimagetrust.db;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationState;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.flywaydb.core.api.output.MigrateResult;
import org.flywaydb.core.api.output.ValidateOutput;
import org.flywaydb.core.api.output.ValidateResult;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Outil de migration des bases MedImage-Trust : seul chemin par lequel Flyway touche une base (déploiement, CI, tests
 * SQL ; les tests Java prennent la même configuration par {@link #configuration(Path)}).
 *
 * <pre>
 *   java -jar db-migrate.jar --root &lt;racine&gt; --connection &lt;fichier&gt; validate [--pending-ok]
 *   java -jar db-migrate.jar --root &lt;racine&gt; --connection &lt;fichier&gt; migrate [--target &lt;version&gt;]
 *   java -jar db-migrate.jar --root &lt;racine&gt; --connection &lt;fichier&gt; info
 * </pre>
 *
 * <ul>
 *   <li>{@code --root} : racine du dépôt ou de la version livrée ({@code /opt/medimage/releases/<sha>}). La
 *       configuration est {@value #CONF}, les migrations sont dans {@link #MIGRATION_DIRS} (une seule base, numéros
 *       de version uniques sur les deux dossiers).</li>
 *   <li>{@code --connection} : fichier {@code flyway.url}, {@code flyway.user}, {@code flyway.password} (en prod
 *       {@code /etc/medimage/flyway-medimage.conf}, créé par {@code bootstrap-postgres.sh}). Lisible par son seul
 *       propriétaire (600 ou 400) : sinon, refus. Adresse, compte et mot de passe ne passent jamais en argument.</li>
 * </ul>
 *
 * <p>Trois commandes seulement. <b>Aucune commande {@code clean}</b> (ni {@code baseline}, {@code repair},
 * {@code undo}) : elle est refusée avant toute lecture et toute connexion. La configuration doit en plus contenir
 * {@code flyway.cleanDisabled=true}, et l'outil vérifie que Flyway l'a bien prise.</p>
 *
 * <p>Sortie standard : le résultat, une ligne (sauf {@code migrate} : deux lignes {@code clé=valeur}). Journal de
 * Flyway et erreurs : sortie d'erreur. Codes de sortie : {@value #OK} réussite, {@value #FAILURE} échec (Flyway,
 * base pas à jour, fichier invalide), {@value #USAGE} commande refusée ou arguments invalides.</p>
 */
public final class DbMigrate {

    /** Configuration commune, relative à la racine. */
    public static final String CONF = "middleware/db/flyway.conf";
    /** Dossiers des migrations, relatifs à la racine, dans l'ordre de recherche. */
    public static final List<String> MIGRATION_DIRS = List.of("middleware/api/db/migration", "middleware/iam/db/migration");

    static final int OK = 0;
    static final int FAILURE = 1;
    static final int USAGE = 2;

    /** Commandes admises : aucune n'efface ni ne réécrit l'historique. */
    static final Set<String> COMMANDS = Set.of("validate", "migrate", "info");

    /** Clés propres à chaque environnement, jamais dans la configuration commune. */
    private static final Set<String> ENVIRONMENT_KEYS = Set.of("url", "user", "password", "locations");
    private static final Pattern CONF_LINE = Pattern.compile("flyway\\.([A-Za-z]+)=(.*)");
    private static final Pattern VERSION = Pattern.compile("[1-9][0-9]{0,8}");
    private static final String USAGE_TEXT = """
            usage : db-migrate --root <racine> --connection <fichier> validate [--pending-ok]
                    db-migrate --root <racine> --connection <fichier> migrate [--target <version>]
                    db-migrate --root <racine> --connection <fichier> info""";

    private DbMigrate() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    /** Exécute une commande ; renvoie le code de sortie. */
    public static int run(String[] args, PrintStream out, PrintStream err) {
        Options o;
        try {
            o = Options.parse(args);
        } catch (IllegalArgumentException e) {
            err.println("ERREUR : " + e.getMessage());
            err.println(USAGE_TEXT);
            return USAGE;
        }
        try {
            Connection c = readConnection(o.connection());
            FluentConfiguration config = configuration(o.root()).dataSource(c.url(), c.user(), c.password());
            if (o.pendingOk()) {
                // Base pas encore migrée : une migration en attente n'est pas une erreur de validation.
                config.ignoreMigrationPatterns("*:pending");
            }
            if (o.target() != null) {
                config.target(o.target());
            }
            Flyway flyway = config.load();
            if (!flyway.getConfiguration().isCleanDisabled()) {
                throw new IllegalStateException("Flyway n'a pas pris cleanDisabled=true : arrêt");
            }
            return switch (o.command()) {
                case "validate" -> validate(flyway, out, err);
                case "migrate" -> migrate(flyway, out);
                case "info" -> info(flyway, out, err);
                default -> throw new IllegalStateException("commande non prévue : " + o.command());
            };
        } catch (FlywayException | IllegalStateException e) {
            err.println("ERREUR : " + e.getMessage());
            return FAILURE;
        }
    }

    /**
     * Configuration Flyway de la racine {@code root} : clés de {@value #CONF}, dossiers {@link #MIGRATION_DIRS}.
     * Sans source de données : l'appelant la donne ({@code dataSource(...)}).
     */
    public static FluentConfiguration configuration(Path root) {
        Map<String, String> conf = readConf(root.resolve(CONF));
        String[] locations = MIGRATION_DIRS.stream()
                .map(d -> {
                    Path dir = root.resolve(d).toAbsolutePath().normalize();
                    if (!Files.isDirectory(dir)) {
                        throw new IllegalStateException("dossier de migrations absent : " + dir);
                    }
                    return "filesystem:" + dir.toString().replace('\\', '/');
                })
                .toArray(String[]::new);
        return Flyway.configure().configuration(conf).locations(locations);
    }

    /**
     * Clés {@code flyway.*} de la configuration commune, une par ligne {@code flyway.<clé>=<valeur>}, sans expansion
     * (même lecture qu'avant dans {@code scripts/lib/db.sh}). Refus : ligne mal formée, clé propre à l'environnement
     * (adresse, compte, mot de passe, emplacements), {@code flyway.cleanDisabled} absent ou différent de {@code true}.
     */
    public static Map<String, String> readConf(Path file) {
        Map<String, String> conf = new LinkedHashMap<>();
        for (String line : lines(file, "configuration Flyway")) {
            Matcher m = CONF_LINE.matcher(line);
            if (!m.matches()) {
                throw new IllegalStateException("ligne invalide dans " + file + " : « " + line + " »");
            }
            if (ENVIRONMENT_KEYS.contains(m.group(1))) {
                throw new IllegalStateException(file + " ne doit pas définir flyway." + m.group(1)
                        + " (valeur propre à l'environnement)");
            }
            if (conf.put("flyway." + m.group(1), m.group(2).strip()) != null) {
                throw new IllegalStateException("clé en double dans " + file + " : flyway." + m.group(1));
            }
        }
        if (!"true".equals(conf.get("flyway.cleanDisabled"))) {
            throw new IllegalStateException(file + " doit contenir flyway.cleanDisabled=true");
        }
        return conf;
    }

    /** Connexion du propriétaire des migrations. */
    record Connection(String url, String user, String password) {
        @Override
        public String toString() {
            return "Connection[url=" + url + ", user=" + user + "]";
        }
    }

    /**
     * Fichier de connexion : exactement {@code flyway.url} (PostgreSQL), {@code flyway.user} et
     * {@code flyway.password} (vide admis : base jetable de la CI, sans mot de passe). Système POSIX : aucun droit
     * pour le groupe ni pour les autres.
     */
    static Connection readConnection(Path file) {
        PosixFileAttributeView posix = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        if (posix != null && Files.exists(file)) {
            Set<PosixFilePermission> perms;
            try {
                perms = posix.readAttributes().permissions();
            } catch (IOException e) {
                throw new IllegalStateException("droits illisibles : " + file, e);
            }
            Set<PosixFilePermission> others = EnumSet.copyOf(perms);
            others.retainAll(EnumSet.of(PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
                    PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
                    PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE));
            if (!others.isEmpty()) {
                throw new IllegalStateException(file + " doit être en mode 600 (lisible par son seul propriétaire)");
            }
        }
        Map<String, String> values = new LinkedHashMap<>();
        for (String line : lines(file, "fichier de connexion")) {
            Matcher m = CONF_LINE.matcher(line);
            // Jamais la ligne dans le message : elle peut contenir le mot de passe.
            if (!m.matches() || !Set.of("url", "user", "password").contains(m.group(1))) {
                throw new IllegalStateException("ligne invalide dans " + file
                        + " (seules flyway.url, flyway.user et flyway.password sont admises)");
            }
            if (values.put(m.group(1), m.group(2).strip()) != null) {
                throw new IllegalStateException("clé en double dans " + file + " : flyway." + m.group(1));
            }
        }
        String url = values.getOrDefault("url", "");
        String user = values.getOrDefault("user", "");
        if (!url.startsWith("jdbc:postgresql://") || user.isEmpty() || !values.containsKey("password")) {
            throw new IllegalStateException(file + " incomplet (flyway.url jdbc:postgresql://…, flyway.user, "
                    + "flyway.password)");
        }
        return new Connection(url, user, values.get("password"));
    }

    private static List<String> lines(Path file, String what) {
        List<String> all;
        try {
            all = Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(what + " illisible : " + file, e);
        }
        return all.stream()
                .map(l -> l.endsWith("\r") ? l.substring(0, l.length() - 1) : l)
                .filter(l -> !l.isEmpty() && !l.startsWith("#"))
                .toList();
    }

    /** Sommes et noms des migrations appliquées ; écrit {@code validate=ok}. */
    private static int validate(Flyway flyway, PrintStream out, PrintStream err) {
        ValidateResult r = flyway.validateWithResult();
        if (!r.validationSuccessful) {
            if (r.invalidMigrations != null) {
                for (ValidateOutput m : r.invalidMigrations) {
                    err.println("ERREUR : V" + m.version + " (" + m.filepath + ") : "
                            + (m.errorDetails == null ? "invalide" : m.errorDetails.errorMessage));
                }
            }
            if (r.errorDetails != null) {
                err.println("ERREUR : " + r.errorDetails.errorMessage);
            }
            err.println("ERREUR : flyway validate en échec : une migration appliquée a changé, manque ou est mal nommée");
            return FAILURE;
        }
        out.println("validate=ok");
        return OK;
    }

    /**
     * Migrations en attente (toutes dans une transaction avec {@code flyway.group=true}) ; écrit
     * {@code migrations_appliquees=<n>} et {@code version=<version de la base>}.
     */
    private static int migrate(Flyway flyway, PrintStream out) {
        MigrateResult r = flyway.migrate();
        if (!r.success) {
            throw new IllegalStateException("flyway migrate en échec : transaction annulée, base inchangée");
        }
        MigrationInfo current = flyway.info().current();
        out.println("migrations_appliquees=" + r.migrationsExecuted);
        out.println("version=" + (current == null || current.getVersion() == null ? "aucune"
                : current.getVersion().getVersion()));
        return OK;
    }

    /**
     * Liste des migrations (sortie d'erreur) et contrôle : chacune est appliquée ({@code Success}) ou, après un
     * retour arrière du code, appliquée par une version plus récente ({@code Future}). Toute autre (en attente, en
     * échec, ignorée) : échec. Écrit le résumé sur la sortie standard.
     */
    private static int info(Flyway flyway, PrintStream out, PrintStream err) {
        MigrationInfo[] all = flyway.info().all();
        StringBuilder bad = new StringBuilder();
        int applied = 0;
        int future = 0;
        String last = null;
        for (MigrationInfo m : all) {
            String version = m.getVersion() == null ? "?" : m.getVersion().getVersion();
            err.println("V" + version + "\t" + m.getState().getDisplayName() + "\t" + m.getDescription());
            if (m.getState() == MigrationState.SUCCESS || m.getState() == MigrationState.FUTURE_SUCCESS) {
                applied++;
                last = version;
                if (m.getState() == MigrationState.FUTURE_SUCCESS) {
                    future++;
                }
            } else {
                bad.append(bad.isEmpty() ? "" : ", ").append('V').append(version)
                        .append(" (").append(m.getState().getDisplayName()).append(')');
            }
        }
        if (applied == 0) {
            out.println("aucune migration appliquée");
            return FAILURE;
        }
        if (!bad.isEmpty()) {
            out.println("migrations en attente ou en échec : " + bad);
            return FAILURE;
        }
        out.println(applied + " migrations appliquées, dernière version V" + last
                + (future > 0 ? ", dont " + future + " plus récentes que cette version" : ""));
        return OK;
    }

    /** Arguments : options {@code --root}, {@code --connection}, une commande, options de la commande. */
    record Options(Path root, Path connection, String command, boolean pendingOk, String target) {

        static Options parse(String[] args) {
            for (String a : args) {
                // Refus avant toute lecture : aucune base ne peut être vidée par cet outil.
                if (a.equalsIgnoreCase("clean")) {
                    throw new IllegalArgumentException("commande clean refusée : cet outil n'efface jamais une base "
                            + "(seules validate, migrate et info existent)");
                }
            }
            Path root = null;
            Path connection = null;
            String command = null;
            boolean pendingOk = false;
            String target = null;
            for (int i = 0; i < args.length; i++) {
                String a = args[i];
                switch (a) {
                    case "--root" -> root = Path.of(value(args, ++i, a));
                    case "--connection" -> connection = Path.of(value(args, ++i, a));
                    case "--pending-ok" -> pendingOk = true;
                    case "--target" -> target = value(args, ++i, a);
                    default -> {
                        if (a.startsWith("-") || command != null) {
                            throw new IllegalArgumentException("argument inattendu : « " + a + " »");
                        }
                        if (!COMMANDS.contains(a)) {
                            throw new IllegalArgumentException("commande refusée : « " + a
                                    + " » (seules validate, migrate et info existent)");
                        }
                        command = a;
                    }
                }
            }
            if (root == null || connection == null || command == null) {
                throw new IllegalArgumentException("--root, --connection et une commande sont obligatoires");
            }
            if (pendingOk && !command.equals("validate")) {
                throw new IllegalArgumentException("--pending-ok ne s'emploie qu'avec validate");
            }
            if (target != null && (!command.equals("migrate") || !VERSION.matcher(target).matches())) {
                throw new IllegalArgumentException("--target <version entière> ne s'emploie qu'avec migrate");
            }
            return new Options(root, connection, command, pendingOk, target);
        }

        private static String value(String[] args, int i, String option) {
            if (i >= args.length || args[i].startsWith("--")) {
                throw new IllegalArgumentException(option + " attend une valeur");
            }
            return args[i];
        }
    }
}
