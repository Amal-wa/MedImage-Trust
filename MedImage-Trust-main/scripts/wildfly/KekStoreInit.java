import org.wildfly.security.auth.server.IdentityCredentials;
import org.wildfly.security.credential.PasswordCredential;
import org.wildfly.security.credential.store.CredentialStore;
import org.wildfly.security.credential.store.WildFlyElytronCredentialStoreProvider;
import org.wildfly.security.password.interfaces.ClearPassword;
import org.wildfly.security.util.PasswordBasedEncryptionUtil;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;

/**
 * Crée le magasin d'identifiants des KEK, vide, et son mot de passe masqué ({@code <magasin>.mask}). Lancé une fois par
 * prepare_api (scripts/lib/common.sh) avec les bibliothèques Elytron de la distribution WildFly installée.
 *
 * <p>Le mot de passe est tiré ici : il n'est ni affiché, ni passé en argument, ni écrit en clair. Le masquage n'est pas
 * une protection (middleware/api/docs/stockage.md). Un magasin ou un masque présent n'est jamais remplacé.</p>
 */
public final class KekStoreInit {

    public static void main(String[] args) throws Exception {
        Path store = Path.of(args[0]);
        Path mask = Path.of(store + ".mask");
        if (Files.exists(store) || Files.exists(mask)) {
            System.err.println("Magasin des KEK ou mot de passe masqué déjà présent : rien n'est changé");
            System.exit(3);
        }
        SecureRandom random = new SecureRandom();
        byte[] raw = new byte[32];
        random.nextBytes(raw);
        char[] password = HexFormat.of().formatHex(raw).toCharArray();
        byte[] saltBytes = new byte[4];
        random.nextBytes(saltBytes);
        String salt = HexFormat.of().formatHex(saltBytes);
        int iterations = 5_000;
        String masked = "MASK-" + new PasswordBasedEncryptionUtil.Builder().picketBoxCompatibility().salt(salt)
                .iteration(iterations).encryptMode().build().encryptAndEncode(password) + ";" + salt + ";" + iterations;
        Files.createFile(mask, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(mask, masked + "\n", StandardOpenOption.WRITE);
        CredentialStore created = CredentialStore.getInstance("KeyStoreCredentialStore",
                new WildFlyElytronCredentialStoreProvider());
        created.initialize(Map.of("location", store.toString(), "keyStoreType", "PKCS12", "create", "true"),
                new CredentialStore.CredentialSourceProtectionParameter(IdentityCredentials.NONE.withCredential(
                        new PasswordCredential(ClearPassword.createRaw(ClearPassword.ALGORITHM_CLEAR, password)))));
        created.flush();
        Files.setPosixFilePermissions(store, PosixFilePermissions.fromString("rw-------"));
    }
}
