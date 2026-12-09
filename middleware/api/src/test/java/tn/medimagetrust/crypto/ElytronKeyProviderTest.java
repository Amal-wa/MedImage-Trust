package tn.medimagetrust.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.wildfly.security.credential.store.CredentialStore;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** KEK par tenant et par kid dans un vrai magasin Elytron {@code PropertiesCredentialStore}. */
@DisplayName("ElytronKeyProvider : KEK par tenant et par kid, rotation, échec fermé")
class ElytronKeyProviderTest {

    @TempDir
    Path dir;

    @Test
    @DisplayName("Création, relecture après réouverture, rotation (kid + 1), anciens kid gardés")
    void creationEtRotation() {
        Path fichier = dir.resolve("kek.cs");
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        CredentialStore rw = ElytronKeyProvider.ouvrir(fichier, true);
        assertEquals(1, ElytronKeyProvider.creerKek(rw, a));
        assertEquals(1, ElytronKeyProvider.creerKek(rw, b));
        byte[] kekA1 = new ElytronKeyProvider(rw, a).kek(1).getEncoded();

        CredentialStore ro = ElytronKeyProvider.ouvrir(fichier, false);
        ElytronKeyProvider pa = new ElytronKeyProvider(ro, a);
        assertEquals(1, pa.activeKid());
        assertArrayEquals(kekA1, pa.kek(1).getEncoded(), "KEK relue après réouverture");
        assertEquals(32, kekA1.length);
        assertFalse(java.util.Arrays.equals(kekA1, new ElytronKeyProvider(ro, b).kek(1).getEncoded()),
                "une KEK par tenant");

        assertEquals(2, ElytronKeyProvider.creerKek(rw, a));
        ElytronKeyProvider pa2 = new ElytronKeyProvider(ElytronKeyProvider.ouvrir(fichier, false), a);
        assertEquals(2, pa2.activeKid());
        assertArrayEquals(kekA1, pa2.kek(1).getEncoded(), "rotation : l'ancien kid reste lisible");
        assertEquals(1, new ElytronKeyProvider(ElytronKeyProvider.ouvrir(fichier, false), b).activeKid());
    }

    @Test
    @DisplayName("Kid inconnu, tenant sans KEK, magasin absent : refus au message fixe, sans valeur")
    void echecFerme() throws Exception {
        Path fichier = dir.resolve("kek.cs");
        UUID a = UUID.randomUUID();
        CredentialStore rw = ElytronKeyProvider.ouvrir(fichier, true);
        ElytronKeyProvider.creerKek(rw, a);
        ElytronKeyProvider p = new ElytronKeyProvider(rw, a);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> p.kek(7));
        assertEquals("kid inconnu", e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> p.kek(-1));
        assertThrows(IllegalArgumentException.class, () -> new ElytronKeyProvider(rw, UUID.randomUUID()).kek(1),
                "la KEK d'un autre tenant n'est pas lisible");
        IllegalStateException s = assertThrows(IllegalStateException.class,
                () -> new ElytronKeyProvider(rw, UUID.randomUUID()).activeKid());
        assertFalse(s.getMessage().contains("-"), "aucun tenant dans le message");
        assertThrows(IllegalStateException.class, () -> ElytronKeyProvider.ouvrir(dir.resolve("absent.cs"), false));
        assertTrue(p.toString().contains("masqué"));
        String contenu = Files.readString(fichier, StandardCharsets.ISO_8859_1);
        assertTrue(contenu.contains(ElytronKeyProvider.alias(a, 1)), "alias kek-<tenant>-<kid>");
    }

    @Test
    @DisplayName("Chiffrement de fichier : clés dérivées de la KEK du tenant (un autre tenant ne déchiffre pas)")
    void chiffrementParTenant() {
        CredentialStore rw = ElytronKeyProvider.ouvrir(dir.resolve("kek.cs"), true);
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        ElytronKeyProvider.creerKek(rw, a);
        ElytronKeyProvider.creerKek(rw, b);
        CryptoService ca = new CryptoService(new ElytronKeyProvider(rw, a));
        CryptoService cb = new CryptoService(new ElytronKeyProvider(rw, b));
        byte[] id = new byte[16];
        byte[] sealed = ca.encryptFile(1, id, "original".getBytes(StandardCharsets.US_ASCII));
        assertArrayEquals("original".getBytes(StandardCharsets.US_ASCII), ca.decryptFile(1, id, sealed));
        assertThrows(IllegalArgumentException.class, () -> cb.decryptFile(1, id, sealed));
    }
}
