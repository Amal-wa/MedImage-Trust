package tn.medimagetrust.api.storage;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

@DisplayName("Fichiers chiffrés : rien en clair sur le disque, noms aléatoires, liés à leur identifiant, droits")
class EncryptedFileStoreTest {

    private static final byte[] DATA = "PATIENT-SYNTHETIQUE^NOM original.dcm DICM".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path temp;
    private Path root;
    private CryptoService crypto;

    @BeforeEach
    void prepare() throws IOException {
        root = directory(temp.resolve("data"));
        InMemoryKeyProvider keys = new InMemoryKeyProvider();
        keys.registerNewKek(1);
        keys.registerNewKek(2);
        crypto = new CryptoService(keys);
    }

    private static boolean posix(Path p) {
        return p.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private static Path directory(Path p) throws IOException {
        Files.createDirectories(p);
        if (posix(p)) {
            Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rwx------"));
        }
        return p;
    }

    private static EncryptedFileStore store(Path root) {
        return new EncryptedFileStore(Map.of(EncryptedFileStore.ROOT_PROPERTY, root.toString())::get);
    }

    private List<Path> files() throws IOException {
        try (Stream<Path> s = Files.walk(root)) {
            return s.filter(Files::isRegularFile).toList();
        }
    }

    @Tag("SEC04")
    @Test
    @DisplayName("Écrit, relu à l'identique par une autre instance ; ni contenu, ni nom d'origine sur le disque")
    void roundTrip() throws IOException {
        UUID id = store(root).store(crypto, 1, DATA);
        assertArrayEquals(DATA, store(root).read(crypto, 1, id));
        List<Path> files = files();
        assertEquals(1, files.size());
        assertEquals("files/" + id.toString().substring(0, 2) + "/" + id,
                root.relativize(files.getFirst()).toString().replace('\\', '/'));
        String raw = Files.readString(files.getFirst(), StandardCharsets.ISO_8859_1);
        for (String clear : List.of("PATIENT", "original", "DICM")) {
            assertFalse(raw.contains(clear));
        }
        assertNotEquals(id, store(root).store(crypto, 1, DATA), "deux enregistrements, deux noms");
    }

    @Test
    @DisplayName("Contenu écrit en flux : relu à l'identique, empreinte du clair rendue ; producteur en échec : aucun reste")
    void streamed() throws Exception {
        EncryptedFileStore store = store(root);
        EncryptedFileStore.Stored stored = store.store(crypto, 1, out -> {
            out.write(DATA[0]);
            out.write(DATA, 1, DATA.length - 1);
        });
        assertArrayEquals(DATA, store.read(crypto, 1, stored.id()));
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest(DATA), stored.sha256());

        assertThrows(IllegalStateException.class, () -> store.store(crypto, 1, out -> {
            out.write(DATA);
            throw new IOException("synthétique");
        }));
        assertThrows(IllegalArgumentException.class, () -> store.store(crypto, 1, out -> {
            out.write(DATA);
            throw new IllegalArgumentException("synthétique");
        }));
        assertThrows(IllegalArgumentException.class, () -> store.store(crypto, 1, out -> {
            byte[] block = new byte[1024 * 1024];
            for (int i = 0; i <= EncryptedFileStore.MAX_DATA_BYTES / block.length; i++) {
                out.write(block);
            }
        }), "taille maximale tenue aussi en flux");
        assertEquals(1, files().size(), "ni fichier partiel ni temporaire");
    }

    @Test
    @DisplayName("Fichier modifié, renommé, d'un autre kid ou absent : même refus")
    void sameRefusal() throws IOException {
        EncryptedFileStore store = store(root);
        UUID id = store.store(crypto, 1, DATA);
        Path file = files().getFirst();
        String expected = assertThrows(IllegalStateException.class,
                () -> store.read(crypto, 1, UUID.randomUUID())).getMessage();
        assertEquals(expected, assertThrows(IllegalStateException.class, () -> store.read(crypto, 2, id)).getMessage());

        UUID other = UUID.fromString(id.toString().substring(0, 35) + (id.toString().endsWith("0") ? "1" : "0"));
        Files.copy(file, file.resolveSibling(other.toString()));
        assertEquals(expected, assertThrows(IllegalStateException.class,
                () -> store.read(crypto, 1, other)).getMessage(), "fichier copié sous un autre nom");

        byte[] sealed = Files.readAllBytes(file);
        sealed[sealed.length / 2] ^= 1;
        Files.write(file, sealed);
        assertEquals(expected, assertThrows(IllegalStateException.class, () -> store.read(crypto, 1, id)).getMessage());
        assertFalse(expected.contains(id.toString()));
    }

    @Test
    @DisplayName("Taille sur le disque bornée avant la lecture : fichier vide, tronqué ou énorme, même refus")
    void boundedSize() throws IOException {
        EncryptedFileStore store = store(root);
        UUID id = store.store(crypto, 1, DATA);
        Path file = files().getFirst();
        String expected = assertThrows(IllegalStateException.class,
                () -> store.read(crypto, 1, UUID.randomUUID())).getMessage();
        byte[] sealed = Files.readAllBytes(file);
        for (int length : new int[] {0, 12, 27, 28, sealed.length - 1}) {
            Files.write(file, java.util.Arrays.copyOf(sealed, length));
            assertEquals(expected, assertThrows(IllegalStateException.class, () -> store.read(crypto, 1, id)).getMessage());
        }
        // Au-delà de 2 Gio, sans écrire ces octets : la taille seule décide.
        try (var out = new java.io.RandomAccessFile(file.toFile(), "rw")) {
            for (long length : new long[] {EncryptedFileStore.MAX_DATA_BYTES + 29L, Integer.MAX_VALUE, 1L << 32}) {
                out.setLength(length);
                assertEquals(expected,
                        assertThrows(IllegalStateException.class, () -> store.read(crypto, 1, id)).getMessage());
            }
            out.setLength(0);
        }
        assertThrows(IllegalArgumentException.class,
                () -> store.store(crypto, 1, new byte[EncryptedFileStore.MAX_DATA_BYTES + 1]));
        assertEquals(1, files().size(), "rien d'écrit");
    }

    @Test
    @DisplayName("Suppression après un échec en base ; sans effet si le fichier n'existe pas")
    void delete() throws IOException {
        EncryptedFileStore store = store(root);
        UUID id = store.store(crypto, 1, DATA);
        store.delete(id);
        store.delete(id);
        assertTrue(files().isEmpty());
    }

    @Test
    @DisplayName("Écriture impossible : refus, aucun reste")
    void failedWriteLeavesNothing() throws IOException {
        EncryptedFileStore store = store(root);
        store.delete(store.store(crypto, 1, DATA));
        // Un fichier à la place de chaque sous-dossier : toute création échoue.
        Path files = root.resolve("files");
        for (int i = 0; i < 256; i++) {
            Path prefix = files.resolve(String.format("%02x", i));
            Files.deleteIfExists(prefix);
            Files.createFile(prefix);
        }
        assertThrows(IllegalStateException.class, () -> store.store(crypto, 1, DATA));
        for (Path f : files()) {
            assertEquals(0, Files.size(f));
        }
    }

    @Test
    @DisplayName("Nettoyage : vieux temporaires seulement ; fichiers complets et temporaires récents gardés")
    void cleanTemporaries() throws IOException {
        EncryptedFileStore store = store(root);
        UUID id = store.store(crypto, 1, DATA);
        Path complete = files().getFirst();
        Path old = Files.createFile(complete.resolveSibling(UUID.randomUUID() + ".part"));
        Path recent = Files.createFile(complete.resolveSibling(UUID.randomUUID() + ".part"));
        Instant now = Instant.now();
        Files.setLastModifiedTime(old, FileTime.from(now.minusSeconds(7200)));
        Files.setLastModifiedTime(complete, FileTime.from(now.minusSeconds(7200)));
        assertEquals(1, store.cleanTemporaries(now));
        assertTrue(Files.exists(recent));
        assertArrayEquals(DATA, store.read(crypto, 1, id));
    }

    @Test
    @DisplayName("Parcours : fichiers complets assez vieux seulement ; temporaire, autre nom, mauvais sous-répertoire ignorés")
    void olderThan() throws IOException {
        EncryptedFileStore store = store(root);
        store.olderThan(Instant.now(), ids -> fail("aucun fichier"));
        Instant now = Instant.now();
        UUID old = store.store(crypto, 1, DATA);
        Path complete = files().getFirst();
        String prefix = old.toString().substring(0, 2);
        String misplaced = (prefix.equals("00") ? "11" : "00") + UUID.randomUUID().toString().substring(2);
        for (String name : List.of(old.toString().replaceFirst("....$", "zzzz"), old + ".part", "notes.txt", misplaced)) {
            Files.createFile(complete.resolveSibling(name));
        }
        for (Path f : files()) {
            Files.setLastModifiedTime(f, FileTime.from(now.minusSeconds(100)));
        }
        store.store(crypto, 1, DATA);
        List<UUID> seen = new ArrayList<>();
        store.olderThan(now.minusSeconds(50), seen::addAll);
        assertEquals(List.of(old), seen);
        store.olderThan(now.minusSeconds(150), ids -> fail("trop récents"));
    }

    @Test
    @DisplayName("Racine refusée : non configurée, relative, absente, dossier de version ou publié")
    void refusedRoots() throws IOException {
        assertThrows(IllegalStateException.class, () -> new EncryptedFileStore(n -> null).store(crypto, 1, DATA));
        assertThrows(IllegalStateException.class, () -> store(Path.of("data")).store(crypto, 1, DATA));
        assertThrows(IllegalStateException.class, () -> store(temp.resolve("absent")).store(crypto, 1, DATA));
        for (String name : List.of("releases/x/data", "sites/www", "deployments")) {
            Path refused = directory(temp.resolve(name));
            assertThrows(IllegalStateException.class, () -> store(refused).store(crypto, 1, DATA), name);
        }
    }

    @Test
    @DisplayName("POSIX : 700 et 600 ; racine ouverte au groupe ou lien symbolique refusés")
    void permissions() throws IOException {
        Assumptions.assumeTrue(posix(root), "droits POSIX absents (Windows) : vérifié par la CI sous Linux");
        store(root).store(crypto, 1, DATA);
        Path file = files().getFirst();
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
        for (Path d : List.of(file.getParent(), file.getParent().getParent())) {
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(d)));
        }
        Path link = Files.createSymbolicLink(temp.resolve("lien"), root);
        assertThrows(IllegalStateException.class, () -> store(link).store(crypto, 1, DATA));
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwxr-x---"));
        assertThrows(IllegalStateException.class, () -> store(root).store(crypto, 1, DATA));
    }
}
