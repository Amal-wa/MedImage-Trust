package tn.medimagetrust.common.token;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("SEC02")
@DisplayName("PASETO v4.public : signature, falsifications, confusion d'algorithme")
class PasetoV4PublicTest {

    private static final byte[] MESSAGE = "{\"sub\":\"u-1\"}".getBytes(StandardCharsets.UTF_8);
    private static final byte[] FOOTER = "{\"kid\":\"x\"}".getBytes(StandardCharsets.UTF_8);
    private static final byte[] IMPLICIT = "contexte".getBytes(StandardCharsets.UTF_8);

    private final KeyPair keys = generate();

    private static KeyPair generate() {
        try {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String token() {
        return PasetoV4Public.sign(MESSAGE, FOOTER, IMPLICIT, keys.getPrivate());
    }

    private void assertRejected(String token, byte[] implicit) {
        InvalidTokenException e = assertThrows(InvalidTokenException.class,
                () -> PasetoV4Public.verify(token, implicit, keys.getPublic()));
        assertEquals(InvalidTokenException.MESSAGE, e.getMessage());
        assertNull(e.getCause());
        assertEquals(0, e.getStackTrace().length, "aucune trace de pile");
    }

    /** Remplace la partie {@code index} (0 : message ‖ signature, 1 : pied) par ses octets modifiés. */
    private static String alter(String token, int index, int byteOffsetFromEnd) {
        String[] parts = token.substring(PasetoV4Public.HEADER.length()).split("\\.");
        byte[] bytes = Base64Url.decode(parts[index]);
        int pos = byteOffsetFromEnd < 0 ? bytes.length + byteOffsetFromEnd : byteOffsetFromEnd;
        bytes[pos] ^= 0x01;
        parts[index] = Base64Url.encode(bytes);
        return PasetoV4Public.HEADER + String.join(".", parts);
    }

    @Test
    @DisplayName("Aller-retour : message et pied rendus, pied absent du jeton s'il est vide")
    void roundTrip() {
        PasetoV4Public.Verified ok = PasetoV4Public.verify(token(), IMPLICIT, keys.getPublic());
        assertArrayEquals(MESSAGE, ok.message());
        assertArrayEquals(FOOTER, ok.footer());
        String noFooter = PasetoV4Public.sign(MESSAGE, null, null, keys.getPrivate());
        assertEquals(1, noFooter.chars().filter(c -> c == '.').count() - 1);
        assertEquals(0, PasetoV4Public.verify(noFooter, null, keys.getPublic()).footer().length);
    }

    @Test
    @DisplayName("Un octet modifié dans le message : refus")
    void tamperedMessage() {
        assertRejected(alter(token(), 0, 0), IMPLICIT);
    }

    @Test
    @DisplayName("Un octet modifié dans la signature : refus")
    void tamperedSignature() {
        assertRejected(alter(token(), 0, -1), IMPLICIT);
    }

    @Test
    @DisplayName("Un octet modifié dans le pied : refus")
    void tamperedFooter() {
        assertRejected(alter(token(), 1, 2), IMPLICIT);
    }

    @Test
    @DisplayName("Pied retiré ou ajouté : refus")
    void footerRemovedOrAdded() {
        String t = token();
        assertRejected(t.substring(0, t.lastIndexOf('.')), IMPLICIT);
        String bare = PasetoV4Public.sign(MESSAGE, null, IMPLICIT, keys.getPrivate());
        assertRejected(bare + "." + Base64Url.encode(FOOTER), IMPLICIT);
    }

    @Test
    @DisplayName("Assertion implicite différente : refus")
    void wrongImplicitAssertion() {
        assertRejected(token(), "autre".getBytes(StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("Autre clé : refus")
    void wrongKey() {
        String t = PasetoV4Public.sign(MESSAGE, FOOTER, IMPLICIT, generate().getPrivate());
        assertRejected(t, IMPLICIT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"v4.local.", "v3.public.", "v3.local.", "v2.public.", "v1.local.", "V4.PUBLIC.",
            "v4.public", "v4.secret.", "k4.public.", ""})
    @DisplayName("En-tête autre que v4.public. : refus avant tout décodage (attaque alg)")
    void otherHeadersRejected(String header) {
        String body = token().substring(PasetoV4Public.HEADER.length());
        assertRejected(header + body, IMPLICIT);
        // Corps non décodable : même refus, même message (l'en-tête est contrôlé d'abord).
        assertRejected(header + "!!!pas-du-base64!!!", IMPLICIT);
    }

    @Test
    @DisplayName("Base64url non canonique, remplissage, pied vide, trop de parties, jeton nul : refus")
    void malformed() {
        String t = token();
        assertRejected(t + "=", IMPLICIT);
        assertRejected(t.substring(0, t.lastIndexOf('.')) + ".", IMPLICIT);
        assertRejected(t + ".AAAA", IMPLICIT);
        assertRejected(null, IMPLICIT);
        assertRejected(PasetoV4Public.HEADER + Base64Url.encode(new byte[63]), IMPLICIT);
        // Dernier caractère altéré dans ses bits de remplissage : même octets, forme non canonique.
        String head = t.substring(0, t.indexOf('.', PasetoV4Public.HEADER.length()));
        char last = head.charAt(head.length() - 1);
        char twin = (char) (last ^ 0x01);
        if (Character.isLetterOrDigit(twin)) {
            String forged = head.substring(0, head.length() - 1) + twin + t.substring(head.length());
            if (!forged.equals(t)) {
                assertRejected(forged, IMPLICIT);
            }
        }
        assertRejected(PasetoV4Public.HEADER + "A".repeat(PasetoV4Public.MAX_TOKEN_LENGTH), IMPLICIT);
    }

    @Test
    @DisplayName("PAE : encodage de la spécification (LE64 du nombre puis longueur ‖ morceau)")
    void pae() {
        assertArrayEquals(new byte[8], Pae.encode());
        byte[] one = Pae.encode(new byte[0]);
        assertArrayEquals(new byte[] {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, one);
        byte[] test = Pae.encode("test".getBytes(StandardCharsets.US_ASCII));
        assertEquals(8 + 8 + 4, test.length);
        assertArrayEquals("test".getBytes(StandardCharsets.US_ASCII), Arrays.copyOfRange(test, 16, 20));
        assertEquals((byte) 0x7f, Pae.le64(-1L)[7]);
    }
}
