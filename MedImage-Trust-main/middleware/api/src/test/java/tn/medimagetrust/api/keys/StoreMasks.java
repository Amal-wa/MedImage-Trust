package tn.medimagetrust.api.keys;

import org.wildfly.security.util.PasswordBasedEncryptionUtil;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

/** Mots de passe masqués de test, écrits par l'implémentation d'Elytron (celle de {@code elytron-tool mask}). */
public final class StoreMasks {

    private StoreMasks() {
    }

    public static String mask(String password) throws GeneralSecurityException {
        return "MASK-" + new PasswordBasedEncryptionUtil.Builder().picketBoxCompatibility().salt("a1B2c3D4")
                .iteration(1_000).encryptMode().build().encryptAndEncode(password.toCharArray()) + ";a1B2c3D4;1000";
    }

    /** Écrit {@code <store>.mask}. */
    public static void write(Path store, String password) {
        try {
            Files.writeString(Path.of(store + KekStore.MASK_SUFFIX), mask(password) + "\n");
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
