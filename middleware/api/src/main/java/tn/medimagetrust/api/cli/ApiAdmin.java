package tn.medimagetrust.api.cli;

import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.PersistenceException;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.tenant.TenantIds;

import java.io.Console;
import java.io.PrintWriter;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Administration des données de référence et des KEK d'api, en ligne de commande, sur le serveur
 * ({@code scripts/prod/api-admin.sh}). WildFly ne peut pas faire ces écritures : son compte de base n'en a pas le droit,
 * sauf par les fonctions étroites de V14 (politique, rotation et révocation d'une clé).
 *
 * <p>Mêmes règles que les outils d'iam : terminal interactif exigé, événement d'audit écrit d'abord dans la chaîne de
 * l'établissement (audit impossible : rien n'est changé), aucun secret en argument ni dans un message. Codes de
 * sortie : 0 fait, 2 usage, 3 refus. Les opérations sont dans {@link ApiAdminService}.</p>
 */
public final class ApiAdmin {

    static final int DONE = 0;
    static final int USAGE = 2;
    static final int REFUSED = 3;

    private static final Set<String> CONNECTION = Set.of("--jdbc-url", "--db-user", "--db-password-file");
    private static final Pattern LABEL = Pattern.compile("[^\\p{Cntrl}]{1,128}");
    private static final Pattern LOGIN = Pattern.compile("[a-z0-9._-]{3,64}");

    /** Commandes : mot, options attendues, aide. Toutes prennent --tenant, sauf l'export, la restauration, la clé de la
     * plateforme, la vérification du journal et l'essai de restauration. */
    enum Command {
        ISSUER("issuer", "Déclare l'établissement comme émetteur (numéro de 4 octets porté par W).",
                "--tenant", "--label"),
        KEY_NEW("key-new", "Crée une KEK et son kid, qui devient actif ; l'ancien ne sert plus qu'à lire et vérifier.",
                "--tenant"),
        KEYS("keys", "Liste les kid de l'établissement et contrôle chaque KEK du magasin.", "--tenant"),
        PLATFORM_KEY_NEW("platform-key-new", "Crée la KEK de la plateforme : elle ancre les journaux sans clé d'établissement ; "
                + "l'ancienne ne sert plus qu'à vérifier."),
        PLATFORM_KEYS("platform-keys", "Liste les kid de la plateforme et contrôle chaque KEK du magasin."),
        KEY_EXPORT("key-export", "Écrit toutes les KEK, plateforme comprise, dans un fichier chiffré par une phrase de passe, "
                + "et enregistre la date de l'export.", "--file"),
        KEY_RESTORE("key-restore", "Remet dans le magasin les KEK d'un export, contrôlées par le registre des clés.",
                "--file"),
        POLICY("policy", "Autorise (on, par défaut) ou interdit (off) l'émission dégradée.", "--tenant", "--degraded"),
        SECOND_PERSON("second-person", "Exige (on) ou non (off) que la RONI soit validée par une autre personne que celle "
                + "qui a importé l'image.", "--tenant", "--active"),
        BURNED_IN("burned-in", "Autorise (on) ou interdit (off) une copie non marquée d'une image avec annotation ou "
                + "overlay, à zone utile trop petite ou à RONI refusée, avec un motif ; exige aussi policy --degraded on.", "--tenant", "--active"),
        UNMARKED_COPIES("unmarked-copies", "Accepte (on, par défaut) ou refuse (off) les copies non marquées envoyées à "
                + "l'établissement.", "--tenant", "--accept"),
        EXCHANGE("exchange", "Autorise ou retire l'émission de --tenant vers --to ; une copie déjà reçue reste "
                + "lisible.", "--tenant", "--to", "--flow", "--active"),
        RECIPIENT_ADD("recipient-add", "Ajoute un compte de l'établissement --to à l'annuaire de --tenant.",
                "--tenant", "--to", "--login", "--flow", "--label", "--institution"),
        RECIPIENT_SET("recipient-set", "Active ou retire un destinataire.", "--tenant", "--id", "--active"),
        PROTOCOL_ADD("protocol-add", "Ajoute un protocole de recherche lié à un laboratoire de l'annuaire.",
                "--tenant", "--laboratory", "--label", "--token"),
        PROTOCOL_SET("protocol-set", "Active ou retire un protocole.", "--tenant", "--id", "--active"),
        CAPABILITY("capability", "Donne ou retire une habilitation : export_recherche ou extraction_lien.",
                "--tenant", "--login", "--capability", "--active"),
        JOURNAL_VERIFY("journal-verify", "Vérifie la chaîne d'audit et les ancrages de tous les établissements et de la "
                + "plateforme. Chaque résultat est inscrit au journal."),
        RESTORE_TESTED("restore-tested", "Déclare un essai de restauration réussi, aujourd'hui. Sans essai depuis 30 jours, une "
                + "alerte est levée chaque jour.");

        final String word;
        final String help;
        final Set<String> options;

        Command(String word, String help, String... options) {
            this.word = word;
            this.help = help;
            this.options = Set.of(options);
        }

        static Optional<Command> of(String word) {
            return Arrays.stream(values()).filter(c -> c.word.equals(word)).findFirst();
        }
    }

    /** Options validées. */
    record Options(Command command, Map<String, String> values) {
        String text(String name) {
            return values.get(name);
        }

        UUID uuid(String name) {
            return UUID.fromString(values.get(name));
        }

        boolean on(String name) {
            return "on".equals(values.get(name));
        }
    }

    private ApiAdmin() {
    }

    static String help() {
        StringBuilder s = new StringBuilder("Administration d'api : <commande> <options>\n\nCommandes :\n");
        for (Command c : Command.values()) {
            s.append("  ").append(c.word).append("  ").append(String.join(" ", c.options.stream().sorted().toList()))
                    .append("\n      ").append(c.help).append('\n');
        }
        return s.append("\nValeurs : --tenant, --to, --id, --laboratory : UUID ; --active, --accept, --degraded, --token : on ou "
                + "off ;\n--flow : clinique ou recherche ; --label, --institution : libellé pseudonyme, 128 caractères "
                + "au plus.\nConnexion : --jdbc-url <url> --db-user <compte> --db-password-file <fichier 600>\n"
                + "Codes de sortie : 0 fait ; 2 usage ; 3 refus.").toString();
    }

    /** Raisons du refus des arguments (vide si valides). */
    static List<String> problems(String[] args) {
        Optional<Command> command = args.length == 0 ? Optional.empty() : Command.of(args[0]);
        if (command.isEmpty()) {
            return List.of("Commande inconnue ou absente (--help pour l'aide).");
        }
        if (args.length % 2 == 0) {
            return List.of("Options incomplètes : chaque option attend une valeur.");
        }
        List<String> out = new ArrayList<>();
        Map<String, String> v = values(args);
        if (v.size() != (args.length - 1) / 2) {
            out.add("Option donnée deux fois.");
        }
        for (String name : v.keySet().stream().sorted().toList()) {
            if (!CONNECTION.contains(name) && !command.get().options.contains(name)) {
                out.add("Option inconnue pour cette commande : " + name + ".");
            } else if (!valid(name, v.get(name))) {
                out.add("Valeur refusée : " + name + ".");
            }
        }
        for (Set<String> required : List.of(CONNECTION, command.get().options)) {
            required.stream().sorted().filter(name -> !v.containsKey(name))
                    .forEach(name -> out.add("Option manquante : " + name + "."));
        }
        return out;
    }

    private static Map<String, String> values(String[] args) {
        Map<String, String> v = new HashMap<>();
        for (int i = 1; i + 1 < args.length; i += 2) {
            v.put(args[i], args[i + 1]);
        }
        return v;
    }

    private static boolean valid(String name, String value) {
        return switch (name) {
            case "--tenant", "--to" -> TenantIds.parse(value).isPresent();
            case "--id", "--laboratory" -> value.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
            case "--active", "--accept", "--degraded", "--token" -> value.equals("on") || value.equals("off");
            case "--flow" -> value.equals("clinique") || value.equals("recherche");
            case "--capability" -> value.equals("export_recherche") || value.equals("extraction_lien");
            case "--label", "--institution" -> LABEL.matcher(value).matches() && !value.isBlank();
            case "--login" -> LOGIN.matcher(value).matches();
            default -> !value.isBlank();
        };
    }

    public static void main(String[] args) {
        Console console = System.console();
        if (console == null || !console.isTerminal()) {
            throw new IllegalStateException("Terminal interactif requis");
        }
        System.exit(run(console.writer(), prompt -> console.readPassword("%s", prompt), new KekStore(), args));
    }

    /**
     * Déroulé de l'outil ; rend le code de sortie.
     *
     * @param secrets lecture sans écho d'une phrase de passe
     */
    static int run(PrintWriter out, Function<String, char[]> secrets, KekStore store, String[] args) {
        try {
            if (Arrays.asList(args).contains("--help") || Arrays.asList(args).contains("-h")) {
                out.println(help());
                return DONE;
            }
            List<String> problems = problems(args);
            if (!problems.isEmpty()) {
                problems.forEach(out::println);
                return USAGE;
            }
            Options o = new Options(Command.of(args[0]).orElseThrow(), values(args));
            char[] password = OwnerOnlyFiles.firstLine(Path.of(o.text("--db-password-file")));
            try (EntityManagerFactory emf = ApiPersistence.open(o.text("--jdbc-url"), o.text("--db-user"),
                    new String(password), Map.of())) {
                new ApiAdminService(new DataSessions(() -> emf), store, Clock.systemUTC(), secrets, out).execute(o);
                return DONE;
            } finally {
                Arrays.fill(password, '\0');
            }
        } catch (ApiAdminService.JournalAnomaly e) {
            out.println(e.getMessage());
            return REFUSED;
        } catch (ApiAdminService.Refusal | IllegalStateException e) {
            // Messages fixes de l'outil et du magasin : ni secret, ni valeur saisie.
            out.println(e.getMessage() + ". Rien n'est changé.");
            return REFUSED;
        } catch (PersistenceException e) {
            out.println("Base refusée : base injoignable, compte sans le droit d'écrire, ou valeur déjà présente. "
                    + "Rien n'est changé.");
            return REFUSED;
        } finally {
            out.flush();
        }
    }
}
