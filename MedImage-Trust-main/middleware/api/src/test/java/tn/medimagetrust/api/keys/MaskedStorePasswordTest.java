package tn.medimagetrust.api.keys;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

@DisplayName("Mot de passe masqué du magasin des KEK : même format que WildFly")
class MaskedStorePasswordTest {

    @TempDir
    Path dir;

    @Test
    @DisplayName("Valeur masquée par Elytron relue à l'identique, pour toutes les longueurs de 1 à 72")
    void sameAsElytron() throws Exception {
        for (int n = 1; n <= 72; n++) {
            String clear = "k".repeat(n);
            StoreMasks.write(dir.resolve("s"), clear);
            assertEquals(clear, new String(MaskedStorePassword.read(dir.resolve("s.mask"))), "longueur " + n);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "en-clair", "MASK-", "MASK-abc", "MASK-abc;court;1000", "MASK-abc;a1B2c3D4;0",
            "MASK-ab+c;a1B2c3D4;1000", "MASK-abcd;a1B2c3D4;1000;x"})
    @DisplayName("Fichier mal formé, ou mot de passe en clair : refusé, sans citer son contenu")
    void malformedRefused(String content) throws IOException {
        Path file = Files.writeString(dir.resolve("m"), content);
        GeneralSecurityException e = assertThrows(GeneralSecurityException.class, () -> MaskedStorePassword.read(file));
        assertFalse(!content.isEmpty() && e.getMessage().contains(content));
    }

    @Test
    @DisplayName("Fichier absent : refusé")
    void absentRefused() {
        assertThrows(NoSuchFileException.class, () -> MaskedStorePassword.read(dir.resolve("absent")));
    }
}
