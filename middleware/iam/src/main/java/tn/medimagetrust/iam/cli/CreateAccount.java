package tn.medimagetrust.iam.cli;

import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.tenant.TenantIds;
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
import java.io.PrintWriter;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Création d'un compte (le premier administrateur, puis les autres comptes) en ligne de commande, lancée par
 * {@code scripts/iam/create-account.sh}.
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
 *       aléatoire, affiché, puis le compte dedans ; c'est ainsi qu'on crée le premier tenant). L'identifiant de compte
 *       est unique dans son tenant ; deux tenants peuvent avoir le même.</li>
 *   <li>Le mot de passe du compte et celui de la base sont <b>saisis au clavier</b> ({@link Console#readPassword}),
 *       jamais passés en argument ni en variable d'environnement ; saisi deux fois, puis chaîne serveur de
 *       {@link PasswordPolicy#hashNew} (NFKC, 12 à 128 caractères, liste des mots de passe courants, mots du service,
 *       Argon2id).</li>
 *   <li>Le compte est créé avec un secret TOTP (non confirmé) : l'URI {@code otpauth://} est affichée une seule fois,
 *       et la <b>première connexion exige un code TOTP juste</b>, qui confirme le secret. Les codes de secours sont
 *       affichés une seule fois ; ils ne servent qu'une fois le TOTP confirmé.</li>
 *   <li>Clé AES du TOTP : magasin PKCS#12 d'iam ({@code -Dmedimage.iam.keystore.path}, mot de passe dans
 *       {@code MEDIMAGE_IAM_KEYSTORE_PASSWORD}).</li>
 *   <li>Le compte de base de données doit être membre de {@code iam_admin} (création de compte).</li>
 *   <li>Accès aux données par le même dépôt Jakarta Data que le WAR ({@link RepositoryIamStore}), sur l'unité
 *       {@code iam} décrite par {@link IamPersistence} (transactions locales) : aucune connexion JDBC ouverte à la
 *       main. Hibernate est pris dans {@code middleware/iam/target/cli-lib} (même version que WildFly).</li>
 * </ul>
 */
public final class CreateAccount {

    /** Nom de tenant : même règle que la contrainte SQL de la table {@code tenant}. */
    private static final Pattern TENANT_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}");

    private CreateAccount() {
    }

    /** Options de la ligne de commande, validées ; exactement un choix de tenant ({@code tenant} ou {@code newTenantName}). */
    record Options(String url, String dbUser, String login, String etab, Optional<UUID> tenant, String newTenantName,
                   List<String> roles) {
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
        List<String> roles = new ArrayList<>();
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url" -> url = args[i + 1];
                case "--db-user" -> dbUser = args[i + 1];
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
                || !Roles.ALL.containsAll(roles) || args.length % 2 != 0) {
            return Optional.empty();
        }
        return Optional.of(new Options(url, dbUser, login, etab, tenant, newTenantName, List.copyOf(roles)));
    }

    /**
     * Tenant du compte : créé ({@code --create-tenant}, actif, identifiant aléatoire) ou existant et actif
     * ({@code --tenant}). Vide (compte non créé) si le tenant est inconnu, suspendu ou la plateforme.
     */
    static Optional<UUID> tenantFor(IamStore store, Options o, PrintWriter out) {
        if (o.newTenantName() != null) {
            UUID created = UUID.randomUUID();
            store.createTenant(created, o.newTenantName());
            out.println("Tenant créé : " + o.newTenantName() + ", identifiant " + created);
            return Optional.of(created);
        }
        return o.tenant()
                .filter(t -> !TenantIds.PLATFORM.equals(t))
                .filter(t -> store.findTenant(t).filter(IamStore.TenantInfo::active).isPresent());
    }

    /**
     * Crée le compte (TOTP non confirmé, 10 codes de secours) dans le tenant choisi par {@link #tenantFor}.
     *
     * @return vide si le tenant est refusé : rien n'est écrit
     */
    static Optional<Created> create(IamStore store, Options o, String passwordPhc, TotpSecretCipher cipher,
                                    PasswordHasher hasher, SecureRandom random, PrintWriter out) {
        Optional<UUID> tenant = tenantFor(store, o, out);
        if (tenant.isEmpty()) {
            out.println("Tenant inconnu ou suspendu : compte non créé.");
            return Optional.empty();
        }
        UUID id = UUID.randomUUID();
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

    public static void main(String[] args) {
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException("Terminal interactif requis : le mot de passe est saisi au clavier");
        }
        PrintWriter out = console.writer();
        Optional<Options> parsed = options(args);
        if (parsed.isEmpty()) {
            out.println("Usage : --jdbc-url <url> --db-user <compte> (--tenant <uuid> | --create-tenant <nom>) "
                    + "--login <identifiant> --etab <établissement> --roles <rôle[,rôle]>  (rôles : "
                    + String.join(", ", Roles.ALL) + ")");
            out.flush();
            return;
        }
        Options o = parsed.get();
        String login = o.login();
        String dbUser = o.dbUser();
        PasswordPolicy policy = PasswordPolicy.load();
        PasswordHasher hasher = PasswordHasher.specification();
        char[] password = console.readPassword("Mot de passe du compte %s : ", login);
        char[] again = console.readPassword("Encore une fois : ");
        String passwordPhc;
        try {
            if (password == null || !Arrays.equals(password, again)) {
                out.println("Les deux saisies diffèrent : compte non créé.");
                out.flush();
                return;
            }
            passwordPhc = policy.hashNew(password, hasher);
        } catch (PasswordPolicy.RefusedException e) {
            out.println("Mot de passe refusé (" + e.refusal() + ") : 12 à 128 caractères, absent de la liste des "
                    + "mots de passe courants, sans le nom du service.");
            out.flush();
            return;
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
            if (again != null) {
                Arrays.fill(again, '\0');
            }
        }
        char[] dbPassword = console.readPassword("Mot de passe de la base pour %s : ", dbUser);
        SecureRandom random = new SecureRandom();
        KeyStoreSigningKeyProvider keys = new KeyStoreSigningKeyProvider();
        TotpSecretCipher cipher = new TotpSecretCipher(keys::totpKey, random);
        Optional<Created> created = Optional.empty();
        try (EntityManagerFactory emf = IamPersistence.open(o.url(), dbUser, new String(dbPassword), Map.of())) {
            RepositoryIamStore store = new RepositoryIamStore(() -> emf);
            created = create(store, o, passwordPhc, cipher, hasher, random, out);
            if (created.isEmpty()) {
                out.flush();
                return;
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
        } finally {
            created.ifPresent(c -> Arrays.fill(c.totpSecret(), (byte) 0));
            Arrays.fill(dbPassword, '\0');
        }
    }
}
