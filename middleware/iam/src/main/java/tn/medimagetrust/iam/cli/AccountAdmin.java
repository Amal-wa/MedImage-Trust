package tn.medimagetrust.iam.cli;

import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;

import java.io.Console;
import java.io.PrintWriter;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Administration d'un compte existant, en ligne de commande ({@code scripts/prod/disable-account.sh},
 * {@code scripts/prod/reset-mfa.sh}) :
 *
 * <pre>
 *   AccountAdmin disable   --jdbc-url &lt;url&gt; --db-user &lt;compte&gt; [--db-password-file &lt;f&gt;] --tenant &lt;uuid&gt; --login &lt;id&gt;
 *   AccountAdmin enable    (mêmes options)
 *   AccountAdmin reset-mfa (mêmes options)
 * </pre>
 *
 * <ul>
 *   <li><b>disable</b> : le compte ne peut plus se connecter ; iam refuse aussi tout échange de code, tout
 *       rafraîchissement (la famille présentée est révoquée) et toute ré-authentification ; un jeton d'accès déjà émis
 *       est refusé dès la requête suivante. <b>enable</b> annule la désactivation, sans rouvrir ces sessions.</li>
 *   <li><b>reset-mfa</b> : nouveau secret TOTP, non confirmé (la prochaine connexion exige un code TOTP juste), et
 *       10 nouveaux codes de secours ; les anciens codes et l'ancien secret ne servent plus. Secret et codes sont
 *       affichés une seule fois : terminal interactif exigé (jamais dans un tube ni un fichier).</li>
 *   <li>Chaque action écrit d'abord un événement d'audit {@code ACCOUNT_ADMIN} dans la chaîne du tenant (motif
 *       {@code account_disabled}, {@code account_enabled} ou {@code mfa_reset}, ressource = {@code sub} du compte) ;
 *       audit impossible : rien n'est changé.</li>
 *   <li>Compte de base : membre de {@code iam_admin} (droits de {@code V6__iam_account_admin.sql}). Mot de passe de la
 *       base : {@code --db-password-file} (fichier 600) ou saisi au clavier.</li>
 *   <li>Codes de sortie : 0 fait ; 2 usage (raison précise) ; 3 refus (tenant ou compte introuvable, base
 *       injoignable, droits insuffisants, audit impossible) : rien n'est changé.</li>
 * </ul>
 */
public final class AccountAdmin {

    /** Code de sortie : action faite. */
    static final int DONE = 0;
    /** Code de sortie : options invalides. */
    static final int USAGE = 2;
    /** Code de sortie : refus, rien n'est changé. */
    static final int REFUSED = 3;

    private static final Pattern LOGIN = Pattern.compile(CreateAccount.LOGIN_RULE);
    /** Acteur de l'audit : l'outil, lancé par le compte système (jamais une personne nommée ni une adresse). */
    private static final Pattern SAFE_USER = Pattern.compile("[A-Za-z0-9._-]{1,32}");

    /** Commande. */
    enum Command {
        DISABLE("disable", "account_disabled"),
        ENABLE("enable", "account_enabled"),
        RESET_MFA("reset-mfa", "mfa_reset");

        final String word;
        final String auditReason;

        Command(String word, String auditReason) {
            this.word = word;
            this.auditReason = auditReason;
        }

        static Optional<Command> of(String word) {
            return Arrays.stream(values()).filter(c -> c.word.equals(word)).findFirst();
        }
    }

    /** Options validées. */
    record Options(Command command, String url, String dbUser, Optional<java.nio.file.Path> dbPasswordFile,
                   UUID tenant, String login) {
    }

    /** Résultat d'un nouveau second facteur : secret et codes à afficher une fois. */
    record NewSecondFactor(byte[] totpSecret, List<String> recoveryCodes) {
    }

    static final String HELP = String.join("\n",
            "Administration d'un compte iam existant.",
            "",
            "Commandes :",
            "  disable     désactive le compte (plus aucune connexion ni jeton) ; réversible par enable",
            "  enable      réactive le compte",
            "  reset-mfa   nouveau secret TOTP en attente et 10 nouveaux codes de secours (affichés une fois)",
            "",
            "Options :",
            "  --jdbc-url <url>          base PostgreSQL",
            "  --db-user <compte>        compte de base membre de iam_admin (medimage_admin en prod)",
            "  --db-password-file <f>    mot de passe de la base, première ligne d'un fichier 600 (sinon saisi)",
            "  --tenant <uuid>           tenant du compte : UUID canonique en minuscules",
            "  --login <identifiant>     " + CreateAccount.LOGIN_RULE,
            "",
            "Codes de sortie : 0 fait ; 2 usage ; 3 refus (rien n'est changé).");

    private AccountAdmin() {
    }

    /** Raisons précises du refus des arguments (vide si valides). */
    static List<String> problems(String[] args) {
        List<String> out = new ArrayList<>();
        if (args.length == 0 || Command.of(args[0]).isEmpty()) {
            out.add("Commande attendue en premier : disable, enable ou reset-mfa (--help pour l'aide).");
            return out;
        }
        if ((args.length - 1) % 2 != 0) {
            out.add("Options incomplètes : chaque option attend une valeur.");
            return out;
        }
        Map<String, String> v = new java.util.HashMap<>();
        for (int i = 1; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url", "--db-user", "--db-password-file", "--tenant", "--login" -> v.put(args[i], args[i + 1]);
                default -> out.add("Option inconnue : " + args[i] + " (--help pour l'aide).");
            }
        }
        for (String required : new String[] {"--jdbc-url", "--db-user", "--tenant", "--login"}) {
            if (v.get(required) == null || v.get(required).isBlank()) {
                out.add("Option manquante : " + required + ".");
            }
        }
        if (v.get("--tenant") != null && TenantIds.parse(v.get("--tenant")).isEmpty()) {
            out.add("Tenant refusé : --tenant attend un UUID canonique en minuscules (jamais le tenant plateforme).");
        }
        if (v.get("--login") != null && !LOGIN.matcher(v.get("--login")).matches()) {
            out.add("Identifiant refusé : il doit respecter " + CreateAccount.LOGIN_RULE + ".");
        }
        if (v.get("--db-password-file") != null && v.get("--db-password-file").isBlank()) {
            out.add("Option vide : --db-password-file.");
        }
        return out;
    }

    /** Options validées, ou vide (voir {@link #problems}). */
    static Optional<Options> options(String[] args) {
        if (!problems(args).isEmpty()) {
            return Optional.empty();
        }
        Map<String, String> v = new java.util.HashMap<>();
        for (int i = 1; i + 1 < args.length; i += 2) {
            v.put(args[i], args[i + 1]);
        }
        return Optional.of(new Options(Command.of(args[0]).orElseThrow(), v.get("--jdbc-url"), v.get("--db-user"),
                Optional.ofNullable(v.get("--db-password-file")).map(java.nio.file.Path::of),
                TenantIds.parse(v.get("--tenant")).orElseThrow(), v.get("--login")));
    }

    /** Acteur de l'audit : {@code cli:<compte système>} si son nom est sûr, sinon {@code cli}. */
    static String actor() {
        String user = System.getProperty("user.name", "");
        return SAFE_USER.matcher(user).matches() ? "cli:" + user : "cli";
    }

    /**
     * Désactive ou réactive le compte. Audit d'abord ; audit impossible ou compte introuvable : rien n'est changé.
     *
     * @return le compte visé, ou vide (refus, message déjà écrit)
     */
    static Optional<Account> setDisabled(IamStore store, AuditSink audit, Clock clock, Options o, boolean disabled,
                                         PrintWriter out) {
        Optional<Account> account = target(store, o, out);
        if (account.isEmpty() || !audited(audit, clock, o, account.get(), out)) {
            return Optional.empty();
        }
        if (!store.setDisabled(o.tenant(), account.get().id(), disabled, clock.instant())) {
            out.println("Compte introuvable au moment de l'écriture : rien n'est changé.");
            return Optional.empty();
        }
        return account;
    }

    /**
     * Nouveau second facteur : secret TOTP non confirmé et 10 codes de secours ; anciens codes invalidés.
     *
     * @return le secret et les codes à afficher une fois, ou vide (refus, message déjà écrit)
     */
    static Optional<NewSecondFactor> resetMfa(IamStore store, AuditSink audit, Clock clock, Options o,
                                              TotpSecretCipher cipher, PasswordHasher hasher, SecureRandom random,
                                              PrintWriter out) {
        Optional<Account> account = target(store, o, out);
        if (account.isPresent() && account.get().passwordPhc() == null) {
            out.println("Compte jamais activé : il n'a pas encore de second facteur. Un administrateur émet un nouveau "
                    + "code d'activation dans l'application. Rien n'est changé.");
            return Optional.empty();
        }
        if (account.isEmpty() || !audited(audit, clock, o, account.get(), out)) {
            return Optional.empty();
        }
        byte[] secret = Totp.newSecret(random);
        List<String> codes = RecoveryCodes.generate(random);
        List<String> phcs = new ArrayList<>();
        for (String c : codes) {
            phcs.add(hasher.hash(RecoveryCodes.hashInput(c)));
        }
        if (!store.resetSecondFactor(o.tenant(), account.get().id(), cipher.seal(account.get().id(), secret), phcs,
                clock.instant())) {
            Arrays.fill(secret, (byte) 0);
            out.println("Compte introuvable au moment de l'écriture : rien n'est changé.");
            return Optional.empty();
        }
        return Optional.of(new NewSecondFactor(secret, codes));
    }

    /** Compte visé : tenant existant, compte de cet identifiant dans ce tenant. */
    private static Optional<Account> target(IamStore store, Options o, PrintWriter out) {
        if (store.findTenant(o.tenant()).isEmpty()) {
            out.println("Tenant inconnu : " + o.tenant() + ". Rien n'est changé.");
            return Optional.empty();
        }
        Optional<Account> account = store.findAccountByLogin(o.tenant(), o.login());
        if (account.isEmpty()) {
            out.println("Compte introuvable dans le tenant " + o.tenant() + " : " + o.login() + ". Rien n'est changé.");
        }
        return account;
    }

    /** Réactiver un administrateur lève l'alerte A5 : motif à part. */
    private static String reason(Command command, Account account) {
        return command == Command.ENABLE && account.roles().contains(Roles.ADMINISTRATEUR) ? "admin_enabled"
                : command.auditReason;
    }

    /** Événement d'audit de l'action, avant elle ; faux (et message) s'il ne peut pas être écrit. */
    private static boolean audited(AuditSink audit, Clock clock, Options o, Account account, PrintWriter out) {
        try {
            audit.record(AuditEvent.of(o.tenant(), AuditEventType.ACCOUNT_ADMIN, actor(), account.id().toString(),
                    AuditOutcome.SUCCESS, reason(o.command(), account), clock));
            return true;
        } catch (RuntimeException e) {
            out.println("Audit impossible (base injoignable ou compte de base sans le droit d'écrire audit_log) : "
                    + "rien n'est changé.");
            return false;
        }
    }

    public static void main(String[] args) {
        // Terminal interactif exigé, comme CreateAccount : l'outil n'écrit que sur la console (jamais sur la sortie
        // standard redirigée), et reset-mfa y affiche un secret.
        Console console = CreateAccount.requireTerminal(System.console());
        System.exit(run(console, console.writer(), args));
    }

    /** Déroulé de l'outil ; rend le code de sortie. {@code console} : terminal (exigé pour reset-mfa), ou null. */
    static int run(Console console, PrintWriter out, String[] args) {
        if (Arrays.asList(args).contains("--help") || Arrays.asList(args).contains("-h")) {
            out.println(HELP);
            out.flush();
            return DONE;
        }
        List<String> problems = problems(args);
        if (!problems.isEmpty()) {
            problems.forEach(out::println);
            out.println("Usage : <disable|enable|reset-mfa> --jdbc-url <url> --db-user <compte> "
                    + "[--db-password-file <fichier 600>] --tenant <uuid> --login <identifiant>  (--help)");
            out.flush();
            return USAGE;
        }
        Options o = options(args).orElseThrow();
        if (o.command() == Command.RESET_MFA) {
            try {
                CreateAccount.requireTerminal(console);
            } catch (IllegalStateException e) {
                out.println("Terminal interactif requis : le nouveau secret et les codes de secours sont affichés une "
                        + "seule fois.");
                out.flush();
                return REFUSED;
            }
        }
        char[] dbPassword = o.dbPasswordFile().map(CreateAccount::readDbPasswordFile).orElse(null);
        if (dbPassword == null) {
            if (console == null) {
                out.println("Mot de passe de la base : --db-password-file <fichier 600>, ou un terminal pour le saisir.");
                out.flush();
                return REFUSED;
            }
            dbPassword = console.readPassword("Mot de passe de la base pour %s : ", o.dbUser());
            if (dbPassword == null) {
                return REFUSED;
            }
        }
        Clock clock = Clock.systemUTC();
        try (EntityManagerFactory emf = IamPersistence.open(o.url(), o.dbUser(), new String(dbPassword), Map.of())) {
            RepositoryIamStore store = new RepositoryIamStore(() -> emf);
            RepositoryAuditSink audit = new RepositoryAuditSink(() -> emf);
            return switch (o.command()) {
                case DISABLE, ENABLE -> {
                    boolean disabled = o.command() == Command.DISABLE;
                    Optional<Account> done = setDisabled(store, audit, clock, o, disabled, out);
                    if (done.isPresent()) {
                        out.println((disabled ? "Compte désactivé : " : "Compte réactivé : ") + o.login()
                                + " (sub " + done.get().id() + "), tenant " + o.tenant() + ". Événement d'audit écrit.");
                    }
                    out.flush();
                    yield done.isPresent() ? DONE : REFUSED;
                }
                case RESET_MFA -> {
                    SecureRandom random = new SecureRandom();
                    KeyStoreSigningKeyProvider keys = new KeyStoreSigningKeyProvider();
                    TotpSecretCipher cipher = new TotpSecretCipher(keys::totpKey, random);
                    Optional<NewSecondFactor> fresh = resetMfa(store, audit, clock, o, cipher,
                            PasswordHasher.specification(), random, out);
                    if (fresh.isEmpty()) {
                        out.flush();
                        yield REFUSED;
                    }
                    try {
                        out.println("Nouveau second facteur pour " + o.login() + ", tenant " + o.tenant() + ".");
                        out.println("Enregistrez ce secret dans l'application TOTP (affiché une seule fois) :");
                        out.println("  " + Totp.otpauthUri("MedImage-Trust", o.login(), fresh.get().totpSecret()));
                        out.println("Codes de secours (affichés une seule fois, à usage unique ; les anciens ne servent "
                                + "plus) :");
                        for (String code : fresh.get().recoveryCodes()) {
                            out.println("  " + code);
                        }
                        out.println("La prochaine connexion exige un code TOTP juste (pas un code de secours).");
                        out.flush();
                        yield DONE;
                    } finally {
                        Arrays.fill(fresh.get().totpSecret(), (byte) 0);
                    }
                }
            };
        } catch (RepositoryIamStore.IamStoreException e) {
            out.println("Base refusée : base injoignable, mot de passe de la base refusé ou compte " + o.dbUser()
                    + " sans le rôle iam_admin. Rien n'est changé.");
            out.flush();
            return REFUSED;
        } finally {
            Arrays.fill(dbPassword, '\0');
        }
    }
}
