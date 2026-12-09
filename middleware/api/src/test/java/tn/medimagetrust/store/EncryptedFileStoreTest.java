package tn.medimagetrust.store;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Originaux chiffrés : écriture atomique dans le dossier du tenant, nom opaque, relecture contrôlée par SHA-256,
 * altération signalée (A6) et refusée. KEK en mémoire ({@link InMemoryKeyProvider}, tests seulement).
 */
@DisplayName("EncryptedFileStore : chiffré, atomique, par tenant, altération refusée")
class EncryptedFileStoreTest {

    @TempDir
    Path racine;

    private final Map<UUID, CryptoService> cryptos = new ConcurrentHashMap<>();
    private final List<UUID> alertes = new ArrayList<>();
    private EncryptedFileStore store;
    private final UUID tenant = UUID.randomUUID();
    private final UUID autre = UUID.randomUUID();

    @BeforeEach
    void setUp() throws Exception {
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(racine, PosixFilePermissions.fromString("rwx------"));
        }
        for (UUID t : List.of(tenant, autre)) {
            InMemoryKeyProvider kp = new InMemoryKeyProvider();
            kp.registerNewKek(1);
            cryptos.put(t, new CryptoService(kp));
        }
        store = new EncryptedFileStore(racine, cryptos::get, (t, id) -> alertes.add(id));
    }

    private static byte[] sha256(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    @Test
    @DisplayName("Écrit chiffré sous <racine>/<tenant>/<id>, relu à l'identique ; jamais remplacé")
    void ecritureEtLecture() throws Exception {
        UUID id = UUID.randomUUID();
        byte[] contenu = "DICM-synthetique".repeat(100).getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        store.ecrire(tenant, id, 1, contenu);
        Path f = racine.resolve(tenant.toString()).resolve(id.toString());
        assertTrue(Files.isRegularFile(f));
        byte[] disque = Files.readAllBytes(f);
        assertFalse(new String(disque, java.nio.charset.StandardCharsets.ISO_8859_1).contains("DICM-synthetique"),
                "chiffré au repos");
        assertArrayEquals(contenu, store.lire(tenant, id, 1, sha256(contenu)));
        try (var s = Files.list(f.getParent())) {
            assertEquals(1, s.count(), "aucun fichier temporaire laissé");
        }
        assertThrows(EncryptedFileStore.StockageException.class, () -> store.ecrire(tenant, id, 1, new byte[] {1}),
                "un original n'est jamais remplacé");
        assertArrayEquals(contenu, store.lire(tenant, id, 1, sha256(contenu)));
        if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(f.getParent())));
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(f)));
        }
        assertTrue(alertes.isEmpty());
    }

    @Test
    @DisplayName("Fichier modifié, condensat différent, autre tenant ou fichier absent : alerte A6 et refus")
    void alteration() throws Exception {
        UUID id = UUID.randomUUID();
        byte[] contenu = {1, 2, 3, 4, 5};
        store.ecrire(tenant, id, 1, contenu);
        assertThrows(EncryptedFileStore.OriginalAltereException.class,
                () -> store.lire(tenant, id, 1, sha256(new byte[] {9})));
        Path f = racine.resolve(tenant.toString()).resolve(id.toString());
        byte[] disque = Files.readAllBytes(f);
        disque[disque.length - 1] ^= 1;
        Files.write(f, disque);
        EncryptedFileStore.OriginalAltereException e = assertThrows(EncryptedFileStore.OriginalAltereException.class,
                () -> store.lire(tenant, id, 1, sha256(contenu)));
        assertFalse(e.getMessage().contains(id.toString()), "message fixe");
        assertThrows(EncryptedFileStore.OriginalAltereException.class,
                () -> store.lire(autre, id, 1, sha256(contenu)), "dossier d'un autre tenant");
        assertThrows(EncryptedFileStore.OriginalAltereException.class,
                () -> store.lire(tenant, UUID.randomUUID(), 1, sha256(contenu)), "absent");
        assertEquals(4, alertes.size(), "une alerte A6 par refus");
    }

    @Test
    @DisplayName("Racine absente, ou ouverte au groupe (POSIX) : refus (échec fermé)")
    void racineRefusee() throws Exception {
        EncryptedFileStore absent = new EncryptedFileStore(racine.resolve("absent"), cryptos::get, (t, id) -> { });
        assertThrows(EncryptedFileStore.StockageException.class,
                () -> absent.ecrire(tenant, UUID.randomUUID(), 1, new byte[] {1}));
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Files.setPosixFilePermissions(racine, PosixFilePermissions.fromString("rwxr-x---"));
        assertThrows(EncryptedFileStore.StockageException.class,
                () -> store.ecrire(tenant, UUID.randomUUID(), 1, new byte[] {1}));
    }
}
