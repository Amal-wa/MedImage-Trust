package tn.medimagetrust.iam.cli;

import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.keys.KeyStoreSigningKeyProvider;
import tn.medimagetrust.iam.mfa.RecoveryCodes;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.mfa.TotpSecretCipher;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.store.Account;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;

import java.io.Console;
import java.io.PrintWriter;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Création d'un compte (le premier administrateur, puis les autres comptes) en ligne de commande, lancée par
 * {@code scripts/iam/create-account.sh}.
 *
 * <pre>
 *   create-account.sh --jdbc-url jdbc:postgresql://localhost:5432/medimage --db-user medimage_admin \
 *                     --login admin-h1 --etab H1 --roles administrateur
 * </pre>
 *
 * <ul>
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

    private CreateAccount() {
    }

    public static void main(String[] args) {
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException("Terminal interactif requis : le mot de passe est saisi au clavier");
        }
        PrintWriter out = console.writer();
        String url = null;
        String dbUser = null;
        String login = null;
        String etab = null;
        List<String> roles = new ArrayList<>();
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--jdbc-url" -> url = args[i + 1];
                case "--db-user" -> dbUser = args[i + 1];
                case "--login" -> login = args[i + 1];
                case "--etab" -> etab = args[i + 1];
                case "--roles" -> roles.addAll(Arrays.asList(args[i + 1].split(",")));
                default -> throw new IllegalArgumentException("Option inconnue");
            }
        }
        if (url == null || dbUser == null || login == null || etab == null || roles.isEmpty()
                || !Roles.ALL.containsAll(roles) || args.length % 2 != 0) {
            out.println("Usage : --jdbc-url <url> --db-user <compte> --login <identifiant> --etab <établissement> "
                    + "--roles <rôle[,rôle]>  (rôles : " + String.join(", ", Roles.ALL) + ")");
            out.flush();
            return;
        }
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
        UUID id = UUID.randomUUID();
        byte[] secret = Totp.newSecret(random);
        try (EntityManagerFactory emf = IamPersistence.open(url, dbUser, new String(dbPassword), Map.of())) {
            RepositoryIamStore store = new RepositoryIamStore(() -> emf);
            store.createAccount(new Account(id, login, passwordPhc, cipher.seal(id, secret), false, null, 0,
                    roles, etab, ThrottlePolicy.State.CLEAR));
            List<String> codes = RecoveryCodes.generate(random);
            List<String> phcs = new ArrayList<>();
            for (String c : codes) {
                phcs.add(hasher.hash(RecoveryCodes.hashInput(c)));
            }
            store.replaceRecoveryCodes(id, phcs, Clock.systemUTC().instant());
            out.println("Compte créé. Identifiant pseudonyme (sub) : " + id);
            out.println("Enregistrez ce secret dans l'application TOTP (affiché une seule fois) :");
            out.println("  " + Totp.otpauthUri("MedImage-Trust", login, secret));
            out.println("Codes de secours (affichés une seule fois, à usage unique) :");
            for (String c : codes) {
                out.println("  " + c);
            }
            out.println("La première connexion exige un code TOTP juste.");
            out.flush();
        } finally {
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(dbPassword, '\0');
        }
    }
}
