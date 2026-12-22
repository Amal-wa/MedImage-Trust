package tn.medimagetrust.api.emission;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Digests;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.RoniDetector;
import tn.medimagetrust.embedding.RoniProfile;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyMetadata;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyStatus;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

@DisplayName("Fabrication de la copie : masque validé seulement, copie relue et vérifiée avant toute émission")
class CopyMakerTest {

    private static final int KID = 7;
    private static final int ISSUER = 100;
    private static final Instant NOW = Instant.parse("2026-12-22T10:00:00Z");

    private final DicomImage original = StoredDicom.parse(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
    private final ImageRow row = new ImageRow();
    private CryptoService crypto;
    private PublicKeyStatusRegistry registry;

    @BeforeEach
    void prepare() {
        InMemoryKeyProvider keys = new InMemoryKeyProvider();
        keys.registerNewKek(KID);
        crypto = new CryptoService(keys);
        registry = registry(KeyStatus.ACTIVE);
        RoniProfile profile = RoniDetector.detect(original.image());
        row.id = UUID.randomUUID();
        row.caseRef = UUID.randomUUID();
        row.roniMaskSha256 = Digests.maskDigest(profile);
        row.roniProfileVersion = (short) profile.profileVersion();
    }

    private PublicKeyStatusRegistry registry(KeyStatus status) {
        KeyMetadata key = new KeyMetadata(KID, ISSUER, NOW.minusSeconds(3600), null,
                status == KeyStatus.REVOKED ? NOW : null, status, crypto.publicKey(KID));
        return kid -> kid == KID ? Optional.of(key) : Optional.empty();
    }

    private CopyMaker.Copy marked() throws Exception {
        return CopyMaker.marked(original, row, crypto, registry, ISSUER, UUID.randomUUID(), UUID.randomUUID(), NOW);
    }

    @Test
    @DisplayName("Copie marquée : identifiant neuf, paramètres du registre, deux destinataires → deux fichiers différents")
    void markedCopy() throws Exception {
        CopyMaker.Copy a = marked();
        CopyMaker.Copy b = marked();
        assertEquals(KID, a.marking().kid());
        assertEquals(original.bitsStored(), a.marking().bitsStored());
        assertFalse(java.util.Arrays.equals(a.file(), b.file()));
        assertFalse(java.util.Arrays.equals(a.uidSha256(), b.uidSha256()));
        assertFalse(java.util.Arrays.equals(a.marking().proofSha256(), b.marking().proofSha256()));
        assertArrayEquals(a.uidSha256(), StoredDicom.sha256(StoredDicom.parse(a.file()).sopInstanceUid()
                .getBytes(java.nio.charset.StandardCharsets.US_ASCII)));
    }

    @Test
    @DisplayName("Masque recalculé différent du masque validé, ou autre version de profil : aucune copie")
    void otherMask() {
        row.roniMaskSha256[0] ^= 1;
        assertThrows(CopyMaker.ControlException.class, this::marked);
        row.roniMaskSha256[0] ^= 1;
        row.roniProfileVersion++;
        assertThrows(CopyMaker.ControlException.class, this::marked);
    }

    @Test
    @DisplayName("SEC-M03 : preuve invalide à la relecture (clé révoquée ou inconnue au registre) → aucune copie")
    void proofRefused() {
        registry = registry(KeyStatus.REVOKED);
        assertThrows(CopyMaker.ControlException.class, this::marked);
        registry = kid -> Optional.empty();
        assertThrows(CopyMaker.ControlException.class, this::marked);
    }

    @Test
    @DisplayName("Copie non marquée : sans marquage au registre, identifiant neuf")
    void unmarkedCopy() throws Exception {
        CopyMaker.Copy copy = CopyMaker.unmarked(original);
        assertNull(copy.marking());
        assertFalse(original.sopInstanceUid().equals(StoredDicom.parse(copy.file()).sopInstanceUid()));
    }
}
