package tn.medimagetrust.iam.password;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Chaîne serveur : NFKC → longueur → liste NCSC → mots du service → Argon2id.
 *
 * <p>Vecteurs SHA3-224 officiels : programme CAVP du NIST, archive {@code sha-3bytetestvectors.zip} (SHA-256 de
 * l'archive {@code cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c}), fichier
 * {@code SHA3_224ShortMsg.rsp} (« CAVS 19.0, SHA3-224 ShortMsg », SHA-256
 * {@code c2c57e8090b270a7ca154602803c8a30859e737ca65729701df02080dd6c75fd}), entrées
 * {@code Len = 0, 8, 16, 24, 32, 64, 512, 1144} recopiées sans modification.</p>
 */
@Tag("SEC02")
@DisplayName("Politique NIST SP 800-63B côté serveur : 12 à 128 caractères après NFKC, aucune composition, liste NCSC "
        + "complète, mots du service")
class PasswordPolicyTest {

    private static final HexFormat HEX = HexFormat.of();
    private final PasswordPolicy policy = PasswordPolicy.load();

    private static String resourceText() throws IOException {
        try (InputStream in = PasswordPolicy.class.getResourceAsStream(PasswordPolicy.RESOURCE)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @ParameterizedTest(name = "SHA3-224, Len = {0}")
    @CsvSource({
        "0,,6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
        "8,01,488286d9d32716e5881ea1ee51f36d3660d70f0db03b3f612ce9eda4",
        "16,69cb,94bd25c4cf6ca889126df37ddd9c36e6a9b28a4fe15cc3da6debcdd7",
        "24,bf5831,1bb36bebde5f3cb6d8e4672acf6eec8728f31a54dacc2560da2a00cc",
        "32,d148ce6d,0b521dac1efe292e20dfb585c8bff481899df72d59983315958391ba",
        "64,e4ea2c16366b80d6,7dd1a8e3ffe8c99cc547a69af14bd63b15ac26bd3d36b8a99513e89e",
        "512,d1593cd338b7a25bb5413f112a639fe31c981e505c81a820e638c25209e2ce56c8838a7c8117dbadccdec959a6f7cab0cf304315"
            + "701d4ccf0167b4026a6744de,84e18330723e4f90520d0b051a9bf9bd7b5c7ec0177803f15cf740e5",
        "1144,0eef947f1e4f01cdb5481ca6eaa25f2caca4c401612888fecef52e283748c8dfc7b47259322c1f4f985f98f6ad44c13117f51e05"
            + "17c0974d6c7b78af7419bcce957b8bc1db8801c5e280312ef78d6aa47a9cb98b866aaec3d5e26392dda6bbde3fece8a0628b3095"
            + "5b55f03711a8e1eb9e409a7cf84f56c8d0d0f8b9ba184c778fae90dc0f5c3329cb86dcf743bbae,"
            + "98ec52c21cb988b1434b1653dd4ac806d118de6af1bb471c16577c34"
    })
    void nistVectors(int bits, String msg, String md) {
        byte[] message = msg == null ? new byte[0] : HEX.parseHex(msg);
        assertEquals(bits / 8, message.length);
        assertEquals(md, HEX.formatHex(PasswordPolicy.sha3_224(message)));
    }

    @Test
    @DisplayName("Condensat de liste = SHA3-224(UTF-8(repli de casse(NFKC))) : ligature, pleine chasse, casse et ß "
            + "ramenés à la même forme")
    void listDigestChain() {
        String sha3Abc = "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"; // FIPS 202, SHA3-224("abc")
        assertEquals(sha3Abc, HEX.formatHex(PasswordPolicy.listDigest("abc")));
        assertEquals(sha3Abc, HEX.formatHex(PasswordPolicy.listDigest("ABC")));
        assertEquals(sha3Abc, HEX.formatHex(PasswordPolicy.listDigest("ＡＢＣ")), "pleine chasse → NFKC");
        assertArrayEquals(PasswordPolicy.listDigest("ﬁchier-séjour"), PasswordPolicy.listDigest("FICHIER-SÉJOUR"));
        assertArrayEquals(PasswordPolicy.listDigest("straße-kiel"), PasswordPolicy.listDigest("STRASSE-KIEL"));
        String e = "été"; // « é » décomposé puis composé : même forme NFKC
        assertArrayEquals(PasswordPolicy.listDigest(e), PasswordPolicy.listDigest("ÉTÉ"));
    }

    @Test
    @DisplayName("Longueur en points de code après NFKC : 11 refusé, 12 et 128 acceptés, 129 et 130 refusés ; "
            + "1 Mio refusé avant la normalisation")
    void length() {
        assertEquals(PasswordPolicy.Refusal.TOO_SHORT, policy.check("a".repeat(11)));
        assertNull(policy.check("vélo bleu lent"), "aucune règle de composition");
        assertNull(policy.check("x".repeat(128)));
        assertEquals(PasswordPolicy.Refusal.TOO_LONG, policy.check("x".repeat(129)));
        assertEquals(PasswordPolicy.Refusal.TOO_LONG, policy.check("x".repeat(130)));
        // 12 émojis (24 unités UTF-16) : 12 points de code, accepté.
        assertNull(policy.check("😀".repeat(12)));
        // La ligature « ﬁ » devient « fi » : 6 ligatures = 12 caractères après NFKC ; 43 « ﬃ » = 129.
        assertNull(policy.check("ﬁﬁﬁﬁﬁﬁ"));
        assertEquals(PasswordPolicy.Refusal.TOO_LONG, policy.check("ﬃ".repeat(43)));
        // Saisie brute au-delà de la borne : refusée sans normalisation ; aucune entrée d'Argon2id produite.
        String huge = "x".repeat(1 << 20);
        assertEquals(PasswordPolicy.Refusal.TOO_LONG, PasswordPolicy.lengthRefusal(huge));
        assertEquals(PasswordPolicy.Refusal.TOO_LONG,
                PasswordPolicy.lengthRefusal("x".repeat(PasswordPolicy.MAX_RAW_CHARS + 1)));
        assertNull(PasswordPolicy.hashInput(huge));
        assertNull(PasswordPolicy.hashInput("x".repeat(130)));
        assertNull(PasswordPolicy.hashInput(null));
        assertEquals(PasswordPolicy.Refusal.TOO_SHORT, policy.check(null));
        assertArrayEquals("fichier-de-test".getBytes(StandardCharsets.UTF_8),
                PasswordPolicy.hashInput("ﬁchier-de-test"), "entrée d'Argon2id = UTF-8(NFKC)");
    }

    @Test
    @DisplayName("Liste NCSC complète : autant de condensats chargés que l'en-tête en annonce, toutes les entrées "
            + "(aucun filtre de longueur) ; refus sans tenir compte de la casse ; mot du service refusé")
    void commonList() throws IOException {
        String text = resourceText();
        // Nombre exact : celui que l'outil de conversion écrit dans l'en-tête (et pas un minimum arbitraire).
        Matcher m = Pattern.compile("# Produit le .* : (\\d+) entrées \\(toutes, sans filtre de longueur\\), (\\d+) "
                + "condensats").matcher(text);
        assertTrue(m.find(), "en-tête de l'outil (liste complète) absent : régénérer la liste");
        assertEquals(Integer.parseInt(m.group(2)), policy.size(), "condensats chargés = condensats annoncés");
        assertTrue(Integer.parseInt(m.group(1)) >= 99_000, "liste NCSC de 100 000 entrées environ");
        assertTrue(policy.size() >= 90_000, "toutes les entrées, et non les seules de 12 caractères ou plus");
        assertEquals(PasswordPolicy.Refusal.COMMON, policy.check("azertyuiop123"));
        assertEquals(PasswordPolicy.Refusal.COMMON, policy.check("1qaz2wsx3edc"));
        assertEquals(PasswordPolicy.Refusal.COMMON, policy.check("QwErTyUiOp123"));
        // Le nom du service, que la liste NCSC ne contient pas : refusé par la règle des mots du service.
        assertEquals(PasswordPolicy.Refusal.CONTEXT_WORD, policy.check("MedImageTrust2026"));
        assertEquals(PasswordPolicy.Refusal.CONTEXT_WORD, policy.check("mon-medimage-a-moi"));
        assertNull(policy.check("cheval correct agrafe"));
    }

    @Test
    @DisplayName("Serveur : « password » et « 123456 » refusés (longueur, et présents dans la liste complète), sans "
            + "aucun Argon2id ; leurs formes longues refusées comme courantes")
    void passwordAnd123456RefusedByServer() {
        PasswordHasher hasher = new PasswordHasher(new PasswordHasher.Params(1024, 1, 1), new SecureRandom());
        for (String p : new String[] {"password", "123456", "Password", "PASSWORD", "12345678", "qwerty"}) {
            assertEquals(PasswordPolicy.Refusal.TOO_SHORT, policy.check(p), p);
            assertTrue(policy.isCommon(p), "entrée de la liste, quelle que soit sa longueur : " + p);
            PasswordPolicy.RefusedException e = assertThrows(PasswordPolicy.RefusedException.class,
                    () -> policy.hashNew(p.toCharArray(), hasher), p);
            assertEquals(PasswordPolicy.Refusal.TOO_SHORT, e.refusal());
            assertFalse(e.getMessage().contains(p), "message sans la valeur");
        }
        for (String p : new String[] {"password1234", "123456789012", "passwordpassword"}) {
            assertEquals(PasswordPolicy.Refusal.COMMON, policy.check(p), p);
            assertEquals(PasswordPolicy.Refusal.COMMON, assertThrows(PasswordPolicy.RefusedException.class,
                    () -> policy.hashNew(p.toCharArray(), hasher)).refusal(), p);
        }
        assertEquals(PasswordPolicy.Refusal.TOO_LONG, assertThrows(PasswordPolicy.RefusedException.class,
                () -> policy.hashNew("x".repeat(130).toCharArray(), hasher)).refusal());
        assertEquals(0, hasher.computations(), "aucun Argon2id pour un mot de passe refusé");
        String phc = assertDoesNotThrowRefused(hasher, "cheval correct agrafe");
        assertTrue(hasher.verify(PasswordPolicy.hashInput("cheval correct agrafe"), phc).matches());
        assertFalse(policy.isCommon("cheval correct agrafe"));
    }

    private String assertDoesNotThrowRefused(PasswordHasher hasher, String p) {
        try {
            return policy.hashNew(p.toCharArray(), hasher);
        } catch (PasswordPolicy.RefusedException e) {
            throw new AssertionError("refus inattendu : " + e.refusal());
        }
    }

    @Test
    @DisplayName("Ressource : uniquement des condensats SHA3-224 triés sans doublon, aucun mot de passe en clair ; "
            + "source, SHA-256 et licence en tête")
    void resourceHoldsOnlyDigests() throws IOException {
        String text = resourceText();
        assertTrue(text.contains("# Source :"));
        assertTrue(Pattern.compile("# SHA-256 de la liste source : [0-9a-f]{64}").matcher(text).find());
        assertTrue(text.contains("# Licence de la source :"));
        String previous = "";
        for (String line : text.split("\n")) {
            String s = line.strip();
            assertTrue(s.isEmpty() || s.startsWith("#") || s.matches("[0-9a-f]{56}"), "ligne en clair : " + s);
            if (s.matches("[0-9a-f]{56}")) {
                assertTrue(s.compareTo(previous) > 0, "triée, sans doublon");
                previous = s;
            }
        }
        for (String plain : new String[] {"azertyuiop", "password1", "qwerty", "iloveyou", "dragon"}) {
            assertFalse(text.toLowerCase(Locale.ROOT).contains(plain), "aucun mot de passe en clair : " + plain);
        }
    }

    @Test
    @DisplayName("Chargement : liste non triée, avec doublon, en majuscules ou vide refusée (échec fermé)")
    void malformedListRefused() {
        String a = "00".repeat(28);
        String b = "ff".repeat(28);
        for (String bad : new String[] {b + "\n" + a + "\n", a + "\n" + a + "\n", b.toUpperCase(Locale.ROOT) + "\n",
            "# rien\n", a + "\nmotdepasse\n", a.substring(2) + "\n"}) {
            assertThrows(IllegalStateException.class,
                    () -> PasswordPolicy.read(new ByteArrayInputStream(bad.getBytes(StandardCharsets.UTF_8))));
        }
        PasswordPolicy ok = PasswordPolicy.read(new ByteArrayInputStream(("# en-tête\n" + a + "\r\n" + b + "\n")
                .getBytes(StandardCharsets.UTF_8)));
        assertEquals(2, ok.size());
    }

    @Test
    @DisplayName("Outil et serveur : même fonction listDigest ; entrée prise telle quelle, reconnue sous toutes ses "
            + "casses ; recherche dichotomique exacte")
    void toolAndServerUseTheSameChain() {
        List<String> entries = List.of("Straße-Kiel-2026", "İSTANBUL-123456", "ﬁchier-secret-1", "ＡＢＣＤＥＦ１２３４５６",
                "#commence-par-diese", "  espaces-autour  ", "pässwörd-1234", "court");
        PasswordPolicy list = PasswordPolicy.ofEntries(entries);
        assertEquals(entries.size(), list.size());
        for (String entry : entries) {
            String n = PasswordPolicy.normalize(entry);
            for (String form : new String[] {entry, n, n.toLowerCase(Locale.ROOT), n.toUpperCase(Locale.ROOT)}) {
                assertTrue(list.isCommon(form), "forme non reconnue : " + entry);
            }
        }
        assertEquals(PasswordPolicy.Refusal.COMMON, list.check("STRASSE-KIEL-2026"));
        assertTrue(list.isCommon("COURT"), "entrée courte gardée dans la liste");
        assertFalse(list.isCommon("commence-par-diese"), "le # fait partie de l'entrée");
        assertFalse(list.isCommon("espaces-autour"), "les espaces font partie de l'entrée");
        // Dichotomie : chaque condensat d'une liste de 1 000 entrées est trouvé, et aucun autre.
        List<String> many = new java.util.ArrayList<>();
        for (int i = 0; i < 1000; i++) {
            many.add("entree-" + i);
        }
        PasswordPolicy big = PasswordPolicy.ofEntries(many);
        for (int i = 0; i < 1000; i++) {
            assertTrue(big.isCommon("entree-" + i));
            assertFalse(big.isCommon("absente-" + i));
        }
    }
}
