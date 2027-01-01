package tn.medimagetrust.api.keys;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.crypto.AesGcm;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Magasin d'identifiants des KEK : ajout seul, écriture atomique, relecture, échec fermé")
class KekStoreTest {

    @TempDir
    Path dir;

    private final String password = UUID.randomUUID().toString();

    private KekStore store(String pass) {
        Path file = dir.resolve("kek-store.cs");
        if (pass != null) {
            StoreMasks.write(file, pass);
        }
        // Horloge arrêtée : aucune relecture due au temps, seulement celle d'un kid inconnu.
        return new KekStore(Map.of(KekStore.PATH_PROPERTY, file.toString())::get,
                Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC));
    }

    @Test
    @DisplayName("KEK ajoutée, relue par une autre instance ; kid ajouté ensuite vu tout de suite")
    void addAndRead() throws IOException {
        KekStore writer = store(password);
        KekStore reader = store(password);
        assertTrue(writer.all().isEmpty(), "magasin pas encore créé");
        SecretKey first = AesGcm.generateKey();
        assertEquals(1, writer.add(Map.of(1, first)));
        assertArrayEquals(first.getEncoded(), reader.kek(1).orElseThrow().getEncoded());
        assertTrue(reader.kek(2).isEmpty());
        SecretKey second = AesGcm.generateKey();
        assertEquals(1, writer.add(Map.of(2, second)));
        assertArrayEquals(second.getEncoded(), reader.kek(2).orElseThrow().getEncoded());
        assertArrayEquals(first.getEncoded(), reader.kek(1).orElseThrow().getEncoded());
        try (Stream<Path> files = Files.list(dir)) {
            assertTrue(files.noneMatch(f -> f.toString().endsWith(".tmp")), "aucune copie temporaire");
        }
        if (dir.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rw-------", PosixFilePermissions.toString(
                    Files.getPosixFilePermissions(dir.resolve("kek-store.cs"))));
        }
    }

    @Test
    @DisplayName("Une KEK n'est jamais remplacée : même valeur ignorée, autre valeur refusée, fichier inchangé")
    void neverReplaced() throws IOException {
        KekStore store = store(password);
        SecretKey kek = AesGcm.generateKey();
        store.add(Map.of(7, kek));
        byte[] before = Files.readAllBytes(dir.resolve("kek-store.cs"));
        assertEquals(0, store.add(Map.of(7, kek)));
        assertThrows(IllegalArgumentException.class,
                () -> store.add(Map.of(7, AesGcm.generateKey(), 8, AesGcm.generateKey())));
        assertArrayEquals(before, Files.readAllBytes(dir.resolve("kek-store.cs")));
        assertTrue(store.kek(8).isEmpty());
    }

    @Tag("SEC-K04")
    @Test
    @DisplayName("Magasin absent, illisible, mot de passe faux ou absent, chemin absent : refus sans détail")
    void failsClosed() throws IOException {
        assertThrows(IllegalStateException.class, () -> store(password).kek(1));
        store(password).add(Map.of(1, AesGcm.generateKey()));
        String wrong = UUID.randomUUID().toString();
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> store(wrong).kek(1));
        assertFalse(e.getMessage().contains(wrong));
        assertThrows(IllegalStateException.class, () -> store(wrong).add(Map.of(2, AesGcm.generateKey())));
        Files.delete(dir.resolve("kek-store.cs.mask"));
        assertThrows(IllegalStateException.class, () -> store(null).kek(1));
        assertThrows(IllegalStateException.class, () -> store(null).add(Map.of(2, AesGcm.generateKey())));
        assertThrows(IllegalStateException.class, () -> new KekStore(n -> null, Clock.systemUTC()).kek(1));
        Files.write(dir.resolve("kek-store.cs"), new byte[] {1, 2, 3});
        assertThrows(IllegalStateException.class, () -> store(password).kek(1));
        assertEquals("KekStore[contenu masqué]", store(password).toString());
    }
}
