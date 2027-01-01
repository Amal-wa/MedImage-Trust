package tn.medimagetrust.iam.password;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Argon2id (Bouncy Castle) et format PHC.
 *
 * <p>Vecteur officiel : RFC 9106 §5.3 « Argon2id Test Vectors », téléchargée le 01/12/2026 depuis
 * {@code https://www.rfc-editor.org/rfc/rfc9106.txt} (37 228 octets, SHA-256
 * {@code 855c06f060379e34285e83a217e9069b5c72e161a1e54df9af5cd88dbb231f31}) : version 19, mémoire 32 Kio, 3 passes,
 * 4 voies, mot de passe 32 × 0x01, sel 16 × 0x02, secret 8 × 0x03, données associées 12 × 0x04, étiquette de 32
 * octets recopiée sans modification.</p>
 */
@Tag("SEC02")
@DisplayName("Argon2id : vecteur RFC 9106, PHC, recalcul après changement de paramètres, temps constant")
class PasswordHasherTest {

    private static final HexFormat HEX = HexFormat.of();
    /** Paramètres légers pour les tests qui ne mesurent rien (le vecteur RFC fixe les siens). */
    private static final PasswordHasher.Params LIGHT = new PasswordHasher.Params(1024, 1, 1);

    /** Entrée d'Argon2id d'un mot de passe saisi : UTF-8(NFKC), par la chaîne serveur. */
    private static byte[] input(String password) {
        return PasswordPolicy.hashInput(password);
    }

    private static byte[] filled(int n, int value) {
        byte[] b = new byte[n];
        Arrays.fill(b, (byte) value);
        return b;
    }

    @Test
    @DisplayName("RFC 9106 §5.3 : étiquette 0d640df5…01e659 (Argon2id v19, m = 32 Kio, t = 3, p = 4)")
    void rfc9106Vector() {
        byte[] tag = PasswordHasher.argon2id(filled(32, 0x01), filled(16, 0x02),
                new PasswordHasher.Params(32, 3, 4), filled(8, 0x03), filled(12, 0x04), 32);
        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", HEX.formatHex(tag));
    }

    @Test
    @DisplayName("Paramètres de la spécification : m = 19 456 Kio, t = 2, p = 1 (dossier v2.6 §8.2, profil OWASP)")
    void specificationParameters() {
        assertEquals(new PasswordHasher.Params(19_456, 2, 1), PasswordHasher.Params.SPECIFICATION);
        PasswordHasher h = PasswordHasher.specification();
        String phc = h.hash(input("une-phrase-de-test"));
        assertTrue(phc.startsWith("$argon2id$v=19$m=19456,t=2,p=1$"), phc);
        String[] parts = phc.split("\\$");
        assertEquals(16, java.util.Base64.getDecoder().decode(parts[4]).length, "sel de 16 octets");
        assertEquals(32, java.util.Base64.getDecoder().decode(parts[5]).length, "condensat de 32 octets");
    }

    @Test
    @DisplayName("Aller-retour PHC : bon mot de passe accepté, autre refusé, sel neuf à chaque hachage")
    void phcRoundTrip() {
        PasswordHasher h = new PasswordHasher(LIGHT, new SecureRandom());
        byte[] good = input("bonne-valeur-de-test");
        byte[] bad = input("autre-valeur-de-test");
        String phc = h.hash(good);
        assertTrue(h.verify(good, phc).matches());
        assertFalse(h.verify(good, phc).needsRehash());
        assertFalse(h.verify(bad, phc).matches());
        assertNotEquals(phc, h.hash(good), "sel neuf");
        // NFKC appliqué par la chaîne serveur : la ligature et sa forme décomposée donnent la même entrée.
        assertTrue(h.verify(input("ﬁchier-de-test-1"), h.hash(input("fichier-de-test-1"))).matches());
    }

    @Test
    @DisplayName("Paramètres stockés plus faibles que les courants : recalcul demandé, seulement si le mot de passe est juste")
    void rehashAfterParameterChange() {
        byte[] digest = input("valeur-de-test-rehash");
        String weak = new PasswordHasher(LIGHT, new SecureRandom()).hash(digest);
        PasswordHasher stronger = new PasswordHasher(new PasswordHasher.Params(2048, 2, 1), new SecureRandom());
        PasswordHasher.Verification v = stronger.verify(digest, weak);
        assertTrue(v.matches());
        assertTrue(v.needsRehash());
        assertFalse(stronger.verify(input("autre-valeur-de-test-rehash"), weak).needsRehash());
        String rehashed = stronger.hash(digest);
        assertTrue(rehashed.contains("m=2048,t=2,p=1"));
        assertFalse(stronger.verify(digest, rehashed).needsRehash());
    }

    @Test
    @DisplayName("PHC mal formé (Argon2i, base64 tronquée, paramètres absurdes) : jamais accepté ; entrée hors bornes "
            + "refusée")
    void malformedPhc() {
        PasswordHasher h = new PasswordHasher(LIGHT, new SecureRandom());
        byte[] d = input("valeur-de-test-phc");
        for (String bad : new String[] {null, "", "en-clair", "$argon2i$v=19$m=1024,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$"
                + "A".repeat(43), "$argon2id$v=16$m=1024,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$" + "A".repeat(43),
            "$argon2id$v=19$m=1024,t=1,p=1$AAAA$" + "A".repeat(43)}) {
            assertFalse(h.verify(d, bad).matches());
        }
        assertThrows(IllegalArgumentException.class, () -> h.hash(new byte[0]), "entrée vide");
        assertThrows(IllegalArgumentException.class, () -> h.hash(null));
        assertThrows(IllegalArgumentException.class, () -> h.hash(new byte[PasswordHasher.MAX_INPUT_BYTES + 1]),
                "entrée de plus de 512 octets refusée avant le calcul");
        assertEquals(512, PasswordHasher.MAX_INPUT_BYTES);
        assertThrows(IllegalArgumentException.class, () -> new PasswordHasher.Params(4, 1, 1));
    }

    @Test
    @DisplayName("Entrée UTF-8(NFKC) : 128 caractères de 4 octets (512 octets) acceptés ; un calcul Argon2id compté par "
            + "hachage, vérification ou vérification factice, aucun pour une entrée refusée")
    void inputBoundsAndComputations() {
        PasswordHasher h = new PasswordHasher(LIGHT, new SecureRandom());
        assertEquals(0, h.computations(), "le PHC factice du constructeur n'est pas compté");
        byte[] max = input("😀".repeat(128));
        assertEquals(512, max.length);
        String phc = h.hash(max);
        assertTrue(h.verify(max, phc).matches());
        h.dummyVerify();
        assertFalse(h.verify(max, "en-clair").matches(), "PHC mal formé : vérification factice");
        assertEquals(4, h.computations());
        assertThrows(IllegalArgumentException.class, () -> h.verify(new byte[513], phc));
        assertEquals(4, h.computations(), "entrée refusée : aucun calcul");
    }

    @Test
    @DisplayName("Vérification factice : même coût qu'une vérification réelle (rapport des temps médians < 1,5)")
    void dummyCostsTheSame() {
        PasswordHasher h = new PasswordHasher(new PasswordHasher.Params(8192, 2, 1), new SecureRandom());
        byte[] d = input("valeur-de-test-temps");
        String phc = h.hash(d);
        long[] real = new long[15];
        long[] dummy = new long[15];
        for (int i = 0; i < real.length; i++) {
            long t0 = System.nanoTime();
            h.verify(d, phc);
            long t1 = System.nanoTime();
            h.dummyVerify();
            long t2 = System.nanoTime();
            real[i] = t1 - t0;
            dummy[i] = t2 - t1;
        }
        Arrays.sort(real);
        Arrays.sort(dummy);
        double ratio = (double) Math.max(real[7], dummy[7]) / Math.min(real[7], dummy[7]);
        assertTrue(ratio < 1.5, "rapport des médianes : " + ratio);
    }
}
