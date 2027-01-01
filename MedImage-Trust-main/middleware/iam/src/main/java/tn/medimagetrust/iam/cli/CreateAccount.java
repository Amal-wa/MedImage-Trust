package tn.medimagetrust.iam.cli;

import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.account.AccountService;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.IamStore;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.io.Console;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Création d'un compte (le premier administrateur, puis les autres comptes) en ligne de commande, lancée par
 * {@code scripts/iam/create-account.sh} et {@code scripts/prod/create-first-admin.sh}.
 *
 * <pre>
 *   create-account.sh --jdbc-url jdbc:postgresql://localhost:5432/medimage --db-user medimage_admin \
 *                     --create-tenant hopital-h1 --login admin-h1 --etab H1 --roles administrateur
 *   create-account.sh ... --tenant 6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04 --login clinicien-h1 ...
 * </pre>
 *
 * <ul>
 *   <li><b>Tenant.</b> Exactement une option : {@code --tenant <uuid>} (tenant existant et actif, par exemple le
 *       tenant par défaut créé par la migration) ou {@code --create-tenant <nom>} (crée un tenant actif d'identifiant
 *       aléatoire, affiché, puis le compte dedans ; c'est ainsi qu'on crée le premier tenant). Un nom de tenant déjà
 *       pris est refusé avant toute écriture. L'identifiant de compte est unique dans son tenant ; deux tenants
 *       peuvent avoir le même.</li>
 *   <li>Le mot de passe du compte est <b>saisi au clavier, deux fois, sans écho</b> ({@link Console#readPassword}),
 *       jamais passé en argument ni en variable d'environnement. L'outil refuse de démarrer sans terminal interactif
 *       ({@link #requireTerminal}) : une entrée redirigée (tube, fichier) n'est jamais lue comme mot de passe.
 *       Chaîne serveur de {@link PasswordPolicy#hashNew} (NFKC, 12 à 128 caractères, liste des mots de passe
 *       courants, mots du service, Argon2id).</li>
 *   <li>Mot de passe de la base : {@code --db-password-file <fichier>} (première ligne, fichier lisible par son seul
 *       propriétaire : refus sinon), ou saisi au clavier sans cette option. Jamais en argument.</li>
 *   <li>Le compte est créé avec un secret TOTP (non confirmé) : l'URI {@code otpauth://} est affichée une seule fois,
 *       et la <b>première connexion exige un code TOTP juste</b>, qui confirme le secret. Les codes de secours sont
 *       affichés une seule fois ; ils ne servent qu'une fois le TOTP confirmé.</li>
 *   <li>Clé AES du TOTP : magasin PKCS#12 d'iam ({@code -Dmedimage.iam.keystore.path}, mot de passe dans
 *       {@code MEDIMAGE_IAM_KEYSTORE_PASSWORD}).</li>
 *   <li>Le compte de base de données doit être membre de {@code iam_admin} (création de compte).</li>
 *   <li>Code de sortie : 0 compte créé (ou aide affichée) ; 2 usage, avec la raison précise de chaque option refusée
 *       (identifiant hors {@link #LOGIN_RULE}, établissement hors {@link #ETAB_RULE}, rôle inconnu, tenant mal formé) ;
 *       3 refus (saisies différentes, mot de passe refusé, tenant inconnu, suspendu ou déjà existant, identifiant déjà
 *       pris, base injoignable ou droits insuffisants) : rien n'est écrit. Un script peut donc s'arrêter au premier
 *       refus. {@code --help} décrit les formats.</li>
 *   <li>Accès aux données par le même dépôt Jakarta Data que le WAR ({@link RepositoryIamStore}), sur l'unité
 *       {@code iam} décrite par {@link IamPersistence} (transactions locales) : aucune connexion JDBC ouverte à la
 *       main. Hibernate est pris dans {@code middleware/iam/target/cli-lib} (même version que WildFly).</li>
 * </ul>
 */
public final class CreateAccount {

    /** Nom de tenant : même règle que la contrainte SQL de la table {@code tenant}. */
    private static final Pattern TENANT_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}");
    /** Identifiant de connexion : même règle que la contrainte SQL de {@code account.login} (et que la connexion). */
    static final String LOGIN_RULE = "^[a-z0-9][a-z0-9._-]{2,63}$";
    /** Établissement : même règle que la contrainte SQL de {@code account.etab}. */
    static final String ETAB_RULE = "^[A-Za-z0-9._:-]{1,32}$";
    private static final Pattern LOGIN = Pattern.compile(LOGIN_RULE);
    private static final Pattern ETAB = Pattern.compile(ETAB_RULE);

    /** Aide de {@code --help} : options et formats, identiques aux contraintes de la base. */
    static final String HELP = String.join("\n",
            "Création d'un compte iam (mot de passe saisi au clavier, deux fois, sans écho).",
            "",
            "Options :",
            "  --jdbc-url <url>            base PostgreSQL, par exemple jdbc:postgresql://localhost:5432/medimage",
            "  --db-user <compte>          compte de base membre de iam_admin (medimage_admin en prod)",
            "  --db-password-file <f>      mot de passe de la base, première ligne d'un fichier 600 (sinon saisi)",
            "  --tenant <uuid>             tenant existant et actif : UUID canonique en minuscules",
            "  --create-tenant <nom>       ou : nouveau tenant, nom ^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$",
            "  --login <identifiant>       " + LOGIN_RULE + " (minuscules, chiffres, . _ -)",
            "  --etab <établissement>      " + ETAB_RULE,
            "  --roles <rôle[,rôle]>       parmi : " + String.join(", ", Roles.ALL),
            "  --help                      cette aide",
            "",
            "Sortie : identifiant du tenant et du compte, puis une seule fois l'URI otpauth:// du secret TOTP et les",
            "10 codes de secours. La première connexion exige un code TOTP juste (pas un code de secours).",
            "Codes de sortie : 0 compte créé ; 2 usage ; 3 refus (rien n'est écrit).");

    /** Code de sortie : compte créé. */
    static final int CREATED = 0;
    /** Code de sortie : options invalides. */
    static final int USAGE = 2;
    /** Code de sortie : refus, rien n'est écrit. */
    static final int REFUSED = 3;

    private CreateAccount() {
    }

    /**
     * Options de la ligne de commande, validées ; exactement un choix de tenant ({@code tenant} ou
     * {@code newTenantName}). {@code dbPasswordFile} : fichier du mot de passe de la base, ou vide (saisie).
     */
    record Options(String url, String dbUser, String login, String etab, Optional<UUID> tenant, String newTenantName,
                   List<String> roles, Optional<Path> dbPasswordFile) {

        Options(String url, String dbUser, String login, String etab, Optional<UUID> tenant, String newTenantName,
                List<String> roles) {
            this(url, dbUser, login, etab, tenant, newTenantName, roles, Optional.empty());
        }
    }

    /** Compte créé : son tenant, son identifiant, le secret TOTP et les codes de secours (affichés une fois). */
    record Created(UUID tenant, UUID id, byte[] totpSecret, List<String> recoveryCodes) {
    }

    /**
     * Lit les options. Vide si une option manque, si un rôle est inconnu, ou si le choix du tenant n'est pas exactement
     * un {@code --tenant} canonique (jamais la plateforme, refusée par {@link TenantIds#parse}) ou un
     * {@code --create-tenant} au nom valide.
     *
     * @throws IllegalArgumentException option inconnue
     */
    static Optional<Options> options(String[] args) {
        String url = null;
        String dbUser = null;
        String login = null;
        String etab = null;
        String tenantText = null;
        String newTenantName = null;
        String dbPasswordFile = null;
        List<String> roles = new ArrayList<>();
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url" -> url = args[i + 1];
                case "--db-user" -> dbUser = args[i + 1];
                case "--db-password-file" -> dbPasswordFile = args[i + 1];
                case "--login" -> login = args[i + 1];
                case "--etab" -> etab = args[i + 1];
                case "--tenant" -> tenantText = args[i + 1];
                case "--create-tenant" -> newTenantName = args[i + 1];
                case "--roles" -> roles.addAll(Arrays.asList(args[i + 1].split(",")));
                default -> throw new IllegalArgumentException("Option inconnue");
            }
        }
        Optional<UUID> tenant = TenantIds.parse(tenantText);
        boolean tenantChoice = newTenantName == null
                ? tenant.isPresent()
                : tenantText == null && TENANT_NAME.matcher(newTenantName).matches();
        if (url == null || dbUser == null || login == null || etab == null || roles.isEmpty() || !tenantChoice
                || !Roles.ALL.containsAll(roles) || !AccountService.compatible(roles) || args.length % 2 != 0
                || (dbPasswordFile != null && dbPasswordFile.isBlank()) || !LOGIN.matcher(login).matches()
                || !ETAB.matcher(etab).matches()) {
            return Optional.empty();
        }
        return Optional.of(new Options(url, dbUser, login, etab, tenant, newTenantName, List.copyOf(roles),
                Optional.ofNullable(dbPasswordFile).map(Path::of)));
    }

    /**
     * Raisons précises du refus des options, une par ligne (vide si elles sont valides). Chaque message donne la règle
     * attendue ; aucune erreur de saisie n'est jamais présentée comme une base indisponible.
     */
    static List<String> problems(String[] args) {
        List<String> out = new ArrayList<>();
        if (args.length % 2 != 0) {
            out.add("Options incomplètes : chaque option attend une valeur (--help pour l'aide).");
            return out;
        }
        java.util.Map<String, String> v = new java.util.HashMap<>();
        List<String> roles = new ArrayList<>();
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url", "--db-user", "--db-password-file", "--login", "--etab", "--tenant",
                     "--create-tenant" -> v.put(args[i], args[i + 1]);
                case "--roles" -> roles.addAll(Arrays.asList(args[i + 1].split(",")));
                default -> out.add("Option inconnue : " + args[i] + " (--help pour l'aide).");
            }
        }
        for (String required : new String[] {"--jdbc-url", "--db-user", "--login", "--etab"}) {
            if (v.get(required) == null || v.get(required).isBlank()) {
                out.add("Option manquante : " + required + ".");
            }
        }
        String login = v.get("--login");
        if (login != null && !LOGIN.matcher(login).matches()) {
            out.add("Identifiant refusé : il doit respecter " + LOGIN_RULE
                    + " (3 à 64 caractères : minuscules, chiffres, point, souligné, tiret ; il commence par une "
                    + "minuscule ou un chiffre).");
        }
        String etab = v.get("--etab");
        if (etab != null && !ETAB.matcher(etab).matches()) {
            out.add("Établissement refusé : il doit respecter " + ETAB_RULE
                    + " (1 à 32 caractères : lettres, chiffres, point, souligné, deux-points, tiret).");
        }
        if (roles.isEmpty()) {
            out.add("Option manquante : --roles.");
        }
        for (String role : roles) {
            if (!Roles.ALL.contains(role)) {
                out.add("Rôle inconnu : « " + role + " » ; rôles permis : " + String.join(", ", Roles.ALL) + ".");
            }
        }
        if (!AccountService.compatible(roles)) {
            out.add("Rôles refusés : un administrateur n'a aucun autre rôle (ni images, ni clés, ni journal).");
        }
        String tenant = v.get("--tenant");
        String newTenant = v.get("--create-tenant");
        if ((tenant == null) == (newTenant == null)) {
            out.add("Choisir exactement une option : --tenant <uuid> ou --create-tenant <nom>.");
        } else if (tenant != null && TenantIds.parse(tenant).isEmpty()) {
            out.add("Tenant refusé : --tenant attend un UUID canonique en minuscules (jamais le tenant plateforme), "
                    + "par exemple 6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04.");
        } else if (newTenant != null && !TENANT_NAME.matcher(newTenant).matches()) {
            out.add("Nom de tenant refusé : il doit respecter ^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$.");
        }
        String dbPasswordFile = v.get("--db-password-file");
        if (dbPasswordFile != null && dbPasswordFile.isBlank()) {
            out.add("Option vide : --db-password-file.");
        }
        return out;
    }

    /**
     * Console interactive exigée : {@code System.console()} absent, ou présent sans terminal (entrée ou sortie
     * redirigée : depuis le JDK 22, {@code System.console()} peut rendre une console même sans terminal), refus.
     *
     * @throws IllegalStateException pas de terminal interactif
     */
    static Console requireTerminal(Console console) {
        if (console == null || !console.isTerminal()) {
            throw new IllegalStateException("Terminal interactif requis : le mot de passe est saisi au clavier");
        }
        return console;
    }

    /**
     * Mot de passe de la base, première ligne du fichier. Refus si le fichier est vide, illisible, ou si son groupe ou
     * les autres utilisateurs ont un droit dessus (POSIX : mode 600 ou 400 attendu).
     *
     * @throws IllegalStateException fichier refusé (le message ne contient jamais le mot de passe)
     */
    static char[] readDbPasswordFile(Path file) {
        try {
            PosixFileAttributeView posix = Files.getFileAttributeView(file, PosixFileAttributeView.class);
            if (posix != null) {
                Set<PosixFilePermission> open = EnumSet.copyOf(posix.readAttributes().permissions());
                open.retainAll(EnumSet.of(PosixFilePermission.GROUP_READ, PosixFilePermission.GROUP_WRITE,
                        PosixFilePermission.GROUP_EXECUTE, PosixFilePermission.OTHERS_READ,
                        PosixFilePermission.OTHERS_WRITE, PosixFilePermission.OTHERS_EXECUTE));
                if (!open.isEmpty()) {
                    throw new IllegalStateException("Fichier du mot de passe de la base ouvert au groupe ou aux "
                            + "autres (mode 600 attendu) : " + file);
                }
            }
            String content = Files.readString(file, StandardCharsets.UTF_8);
            int end = content.indexOf('\n');
            String line = (end < 0 ? content : content.substring(0, end)).strip();
            if (line.isEmpty()) {
                throw new IllegalStateException("Mot de passe de la base vide : " + file);
            }
            return line.toCharArray();
        } catch (IOException e) {
            throw new IllegalStateException("Fichier du mot de passe de la base illisible : " + file);
        }
    }

    /**
     * Tenant du compte : créé ({@code --create-tenant}, actif, identifiant aléatoire ; refus si le nom existe déjà) ou
     * existant et actif ({@code --tenant}). Vide (compte non créé) si le tenant est inconnu, suspendu, déjà existant
     * ou la plateforme.
     */
    static Optional<UUID> tenantFor(IamStore store, Options o, PrintWriter out) {
        if (o.newTenantName() != null) {
            if (store.findTenantByName(o.newTenantName()).isPresent()) {
                out.println("Tenant déjà existant : " + o.newTenantName() + ". Rien n'est créé.");
                return Optional.empty();
            }
            UUID created = UUID.randomUUID();
            store.createTenant(created, o.newTenantName());
            out.println("Tenant créé : " + o.newTenantName() + ", identifiant " + created);
            return Optional.of(created);
        }
        Optional<IamStore.TenantInfo> info = o.tenant().filter(t -> !TenantIds.PLATFORM.equals(t))
                .flatMap(store::findTenant);
        if (info.isEmpty()) {
            out.println("Tenant inconnu : " + o.tenant().map(UUID::toString).orElse("-") + ". Compte non créé.");
            return Optional.empty();
        }
        if (!info.get().active()) {
            out.println("Tenant suspendu : " + info.get().id() + " (" + info.get().name() + "). Compte non créé.");
            return Optional.empty();
        }
        return Optional.of(info.get().id());
    }

    /**
     * Crée le compte (TOTP non confirmé, 10 codes de secours) dans le tenant choisi par {@link #tenantFor}.
     *
     * @return vide si le tenant est refusé : rien n'est écrit
     */
    static Optional<Created> create(IamStore store, AuditSink audit, Options o, String passwordPhc, TotpSecretCipher cipher,
                                    PasswordHasher hasher, SecureRandom random, PrintWriter out) {
        Optional<UUID> tenant = tenantFor(store, o, out);
        if (tenant.isEmpty()) {
            return Optional.empty();
        }
        if (store.findAccountByLogin(tenant.get(), o.login()).isPresent()) {
            out.println("Identifiant déjà pris dans ce tenant : " + o.login() + ". Compte non créé.");
            return Optional.empty();
        }
        UUID id = UUID.randomUUID();
        if (!audited(audit, tenant.get(), id, o.roles(), out)) {
            return Optional.empty();
        }
        byte[] secret = Totp.newSecret(random);
        try {
            store.createAccount(new Account(tenant.get(), id, o.login(), passwordPhc, cipher.seal(id, secret), false,
                    null, 0, o.roles(), o.etab(), ThrottlePolicy.State.CLEAR));
            List<String> codes = RecoveryCodes.generate(random);
            List<String> phcs = new ArrayList<>();
            for (String c : codes) {
                phcs.add(hasher.hash(RecoveryCodes.hashInput(c)));
            }
            store.createRecoveryCodes(tenant.get(), id, phcs); // insertion seule : droit INSERT de iam_admin
            return Optional.of(new Created(tenant.get(), id, secret, codes));
        } catch (RuntimeException e) {
            Arrays.fill(secret, (byte) 0);
            throw e;
        }
    }

    /**
     * Mêmes événements que la création par un administrateur, avant l'écriture du compte ; un administrateur créé lève donc
     * l'alerte A5. Faux (et message) si le journal refuse.
     */
    private static boolean audited(AuditSink audit, UUID tenant, UUID id, List<String> roles, PrintWriter out) {
        Clock clock = Clock.systemUTC();
        try {
            audit.record(AuditEvent.of(tenant, AuditEventType.ACCOUNT_ADMIN, AccountAdmin.actor(), id + ".new",
                    AuditOutcome.SUCCESS, "account_created", clock));
            for (String role : roles) {
                audit.record(AuditEvent.of(tenant, AuditEventType.PRIVILEGE_CHANGE, AccountAdmin.actor(),
                        id + ".a" + AccountService.roleCode(role), AuditOutcome.SUCCESS, "role_added", clock));
            }
            return true;
        } catch (RuntimeException e) {
            out.println("Audit impossible (base injoignable ou compte de base sans le droit d'écrire audit_log) : compte non créé.");
            return false;
        }
    }

    public static void main(String[] args) {
        System.exit(run(requireTerminal(System.console()), args));
    }

    /** Déroulé de l'outil sur un terminal interactif ; rend le code de sortie. */
    static int run(Console console, String[] args) {
        PrintWriter out = console.writer();
        if (Arrays.asList(args).contains("--help") || Arrays.asList(args).contains("-h")) {
            out.println(HELP);
            out.flush();
            return CREATED;
        }
        List<String> problems = problems(args);
        Optional<Options> parsed = problems.isEmpty() ? options(args) : Optional.empty();
        if (parsed.isEmpty()) {
            problems.forEach(out::println);
            out.println("Usage : --jdbc-url <url> --db-user <compte> [--db-password-file <fichier 600>] "
                    + "(--tenant <uuid> | --create-tenant <nom>) --login <identifiant> --etab <établissement> "
                    + "--roles <rôle[,rôle]>  (--help pour les formats)");
            out.flush();
            return USAGE;
        }
        Options o = parsed.get();
        String login = o.login();
        String dbUser = o.dbUser();
        // Fichier du mot de passe de la base contrôlé avant toute saisie : un refus ne fait rien taper pour rien.
        char[] dbPassword = o.dbPasswordFile().map(CreateAccount::readDbPasswordFile).orElse(null);
        PasswordPolicy policy = PasswordPolicy.load();
        PasswordHasher hasher = PasswordHasher.specification();
        char[] password = console.readPassword("Mot de passe du compte %s : ", login);
        char[] again = console.readPassword("Encore une fois : ");
        String passwordPhc;
        try {
            if (password == null || !Arrays.equals(password, again)) {
                out.println("Les deux saisies diffèrent : compte non créé.");
                out.flush();
                return REFUSED;
            }
            passwordPhc = policy.hashNew(password, hasher);
        } catch (PasswordPolicy.RefusedException e) {
            out.println("Mot de passe refusé (" + e.refusal() + ") : 12 à 128 caractères, absent de la liste des "
                    + "mots de passe courants, sans le nom du service.");
            out.flush();
            return REFUSED;
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
            if (again != null) {
                Arrays.fill(again, '\0');
            }
        }
        if (dbPassword == null) {
            dbPassword = console.readPassword("Mot de passe de la base pour %s : ", dbUser);
            if (dbPassword == null) {
                return REFUSED;
            }
        }
        SecureRandom random = new SecureRandom();
        KeyStoreSigningKeyProvider keys = new KeyStoreSigningKeyProvider();
        TotpSecretCipher cipher = new TotpSecretCipher(keys::totpKey, random);
        Optional<Created> created = Optional.empty();
        try (EntityManagerFactory emf = IamPersistence.open(o.url(), dbUser, new String(dbPassword), Map.of())) {
            RepositoryIamStore store = new RepositoryIamStore(() -> emf);
            try {
                created = create(store, new RepositoryAuditSink(() -> emf), o, passwordPhc, cipher, hasher, random, out);
            } catch (RepositoryIamStore.IamStoreException e) {
                // Saisies déjà validées : reste une base injoignable, un mot de passe de base refusé ou des droits
                // insuffisants (compte de base hors de iam_admin), ou un identifiant déjà pris dans ce tenant.
                out.println("Écriture refusée par la base : base injoignable, mot de passe de la base refusé, compte "
                        + dbUser + " sans le rôle iam_admin, ou identifiant « " + login + " » déjà pris dans ce "
                        + "tenant. Rien n'est créé.");
                out.flush();
                return REFUSED;
            }
            if (created.isEmpty()) {
                out.flush();
                return REFUSED;
            }
            Created c = created.get();
            out.println("Compte créé dans le tenant " + c.tenant() + ". Identifiant pseudonyme (sub) : " + c.id());
            out.println("Enregistrez ce secret dans l'application TOTP (affiché une seule fois) :");
            out.println("  " + Totp.otpauthUri("MedImage-Trust", login, c.totpSecret()));
            out.println("Codes de secours (affichés une seule fois, à usage unique) :");
            for (String code : c.recoveryCodes()) {
                out.println("  " + code);
            }
            out.println("La première connexion exige un code TOTP juste.");
            out.flush();
            return CREATED;
        } finally {
            created.ifPresent(c -> Arrays.fill(c.totpSecret(), (byte) 0));
            Arrays.fill(dbPassword, '\0');
        }
    }
}
