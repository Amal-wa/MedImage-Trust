package tn.medimagetrust.api.keys;

import org.wildfly.security.password.PasswordFactory;
import org.wildfly.security.password.WildFlyElytronPasswordProvider;
import org.wildfly.security.password.interfaces.MaskedPassword;
import org.wildfly.security.password.spec.ClearPasswordSpec;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Mot de passe masqué du magasin des KEK, au format de WildFly : {@code MASK-<valeur>;<sel de 8 caractères>;<tours>}.
 * La même chaîne est la {@code credential-reference} de la ressource Elytron.
 *
 * <p><b>Le masquage n'est pas un chiffrement.</b> Il est réversible par quiconque lit la chaîne : la clé de masquage est
 * une constante publique de WildFly. Il évite seulement un mot de passe lisible à l'œil. La protection réelle est celle
 * des fichiers (compte {@code deploy}, 700 et 600).</p>
 */
final class MaskedStorePassword {

    private static final Pattern FORMAT = Pattern.compile("MASK-([0-9A-Za-z./]{1,512});([0-9A-Za-z]{8});([1-9][0-9]{0,5})");
    /** Constante publique de WildFly et de PicketBox, la même partout : ce n'est pas un secret. */
    private static final String PUBLIC_MASKING_CONSTANT = "somearbitrarycrazystringthatdoesnotmatter";
    private static final String PICKETBOX = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz./";
    private static final String STANDARD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private MaskedStorePassword() {
    }

    /** Mot de passe en clair ; l'appelant efface le tableau. Fichier absent ou mal formé : refus, sans son contenu. */
    static char[] read(Path file) throws IOException, GeneralSecurityException {
        Matcher m = FORMAT.matcher(Files.readString(file, StandardCharsets.US_ASCII).strip());
        if (!m.matches()) {
            throw new GeneralSecurityException("Mot de passe masqué mal formé");
        }
        MaskedPassword masked = MaskedPassword.createRaw(MaskedPassword.ALGORITHM_MASKED_MD5_DES,
                PUBLIC_MASKING_CONSTANT.toCharArray(), Integer.parseInt(m.group(3)),
                m.group(2).getBytes(StandardCharsets.US_ASCII), decode(m.group(1)));
        PasswordFactory factory = PasswordFactory.getInstance(MaskedPassword.ALGORITHM_MASKED_MD5_DES,
                WildFlyElytronPasswordProvider.getInstance());
        return factory.getKeySpec(factory.translate(masked), ClearPasswordSpec.class).getEncodedPassword();
    }

    /** Base64 de PicketBox : autre alphabet, bits calés à droite (complétés par des zéros au début, pas à la fin). */
    private static byte[] decode(String text) {
        StringBuilder standard = new StringBuilder("A".repeat((4 - text.length() % 4) % 4));
        for (char c : text.toCharArray()) {
            standard.append(STANDARD.charAt(PICKETBOX.indexOf(c)));
        }
        byte[] padded = Base64.getDecoder().decode(standard.toString());
        return Arrays.copyOfRange(padded, padded.length - text.length() * 6 / 8, padded.length);
    }
}
