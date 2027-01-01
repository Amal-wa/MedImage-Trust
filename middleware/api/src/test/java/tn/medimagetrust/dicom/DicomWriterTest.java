package tn.medimagetrust.dicom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.dcm4che3.data.Attributes;
import org.dcm4che3.data.Tag;
import org.dcm4che3.data.UID;
import org.dcm4che3.io.DicomInputStream;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.embedding.EmbeddingResult;
import tn.medimagetrust.embedding.FBlockReader;
import tn.medimagetrust.embedding.LsbChannel;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniProfile;

/** Écriture de la copie (SEC-D07) et mode signé. */
class DicomWriterTest {
    private static final long SEED = 0x44434D57L;
    private static final byte[] PRIVATE_VALUE = "VALEUR-PRIVEE-A-RETIRER!".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TRAILING = "MZ-OCTETS-DE-FIN-A-IGNORER".getBytes(StandardCharsets.US_ASCII);

    /** Fichier lu, copie écrite et copie relue. */
    record RoundTrip(DicomImage original, DicomMarking.Marked marked, byte[] copyBytes, String newUid,
                     DicomImage copy) {}

    static RoundTrip roundTrip(DicomFixture f, long seed) throws Exception {
        byte[] file = f.bytes();
        DicomImage original = DicomReaderTest.read(file);
        DicomMarking.Marked m = DicomMarking.mark(original.image(), seed);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String uid = new DicomWriter().writeCopy(original, m.result(), out);
        byte[] copyBytes = out.toByteArray();
        return new RoundTrip(original, m, copyBytes, uid, DicomReaderTest.read(copyBytes));
    }

    private static PixelImage phantom(int bits, int bg, int bgNoise, int body, int bodyNoise) {
        return Phantoms.build(new Phantoms.Spec(512, 512, bits, Photometric.MONOCHROME2, bg, bgNoise, body, bodyNoise,
                256, 256, 150, 190), SEED).image();
    }

    private static Attributes parse(byte[] bytes, Attributes[] fmi, long[] pixelEnd) throws IOException {
        try (DicomInputStream dis = new DicomInputStream(new ByteArrayInputStream(bytes))) {
            fmi[0] = dis.getFileMetaInformation();
            Attributes ds = dis.readDatasetUntilPixelData();
            pixelEnd[0] = dis.getPosition() + dis.length();
            return ds;
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static void collectTags(Attributes a, Set<Integer> out) {
        for (int tag : a.tags()) {
            out.add(tag);
            if (a.getVR(tag) == org.dcm4che3.data.VR.SQ) {
                for (Attributes item : a.getSequence(tag)) collectTags(item, out);
            }
        }
    }

    /** En-tête attendu d'une copie marquée, écrit ici attribut par attribut : l'ancien, plus la dérivation. */
    private static Attributes derivedHeader(DicomImage original) {
        Attributes expected = DicomWriter.sanitizedCopy(original.dataset());
        expected.setString(Tag.ImageType, org.dcm4che3.data.VR.CS, "DERIVED", "SECONDARY");
        expected.setString(Tag.DerivationDescription, org.dcm4che3.data.VR.ST,
                "Copie MedImage-Trust : marques inserees hors de la zone diagnostique");
        Attributes source = new Attributes();
        source.setString(Tag.ReferencedSOPClassUID, org.dcm4che3.data.VR.UI, original.dataset().getString(Tag.SOPClassUID));
        source.setString(Tag.ReferencedSOPInstanceUID, org.dcm4che3.data.VR.UI, original.sopInstanceUid());
        Attributes role = new Attributes();
        role.setString(Tag.CodeValue, org.dcm4che3.data.VR.SH, "121322");
        role.setString(Tag.CodingSchemeDesignator, org.dcm4che3.data.VR.SH, "DCM");
        role.setString(Tag.CodeMeaning, org.dcm4che3.data.VR.LO, "Source image for image processing operation");
        source.newSequence(Tag.PurposeOfReferenceCodeSequence, 1).add(role);
        expected.newSequence(Tag.SourceImageSequence, 1).add(source);
        return expected;
    }

    /** SEC-M06 : image dérivée, source désignée par sa classe et son identifiant ; ce que la source disait d'elle-même est gardé. */
    @org.junit.jupiter.api.Tag("SEC-M06")
    @Test
    void clinicalCopyNamesItsSource() throws Exception {
        DicomFixture f = DicomFixture.of(phantom(12, 200, 40, 2000, 200), 16, 0);
        f.str(0x00080008, "CS", "ORIGINAL\\PRIMARY\\AXIAL");
        f.str(0x00082111, "ST", "Reconstruction 3 mm");
        f.encoded(0x00082112, f.sequence(0x00082112, DicomFixture.element(0x00081155, "UI", "2.25.999".getBytes(StandardCharsets.US_ASCII), 8, true)));
        RoundTrip rt = roundTrip(f, SEED);
        ByteArrayOutputStream plain = new ByteArrayOutputStream();
        new DicomWriter().writeUnmarkedCopy(rt.original(), plain);
        for (DicomImage copy : List.of(rt.copy(), DicomReaderTest.read(plain.toByteArray()))) {
            Attributes ds = copy.dataset();
            assertArrayEquals(new String[] {"DERIVED", "PRIMARY", "AXIAL"}, ds.getStrings(Tag.ImageType));
            assertTrue(ds.getString(Tag.DerivationDescription).startsWith("Reconstruction 3 mm | Copie MedImage-Trust : "));
            assertEquals(1, ds.getSequence(Tag.SourceImageSequence).size());
            Attributes source = ds.getSequence(Tag.SourceImageSequence).getFirst();
            assertEquals(rt.original().sopInstanceUid(), source.getString(Tag.ReferencedSOPInstanceUID));
            assertEquals(rt.original().dataset().getString(Tag.SOPClassUID), source.getString(Tag.ReferencedSOPClassUID));
            assertNotEquals(copy.sopInstanceUid(), source.getString(Tag.ReferencedSOPInstanceUID));
        }
    }

    /** Description trop longue pour la représentation ST : la nôtre reste, entière. */
    @Test
    void longSourceDescriptionIsReplaced() throws Exception {
        DicomFixture f = DicomFixture.of(phantom(12, 200, 40, 2000, 200), 16, 0);
        f.str(0x00082111, "ST", "x".repeat(1000));
        DicomImage original = DicomReaderTest.read(f.bytes());
        assertEquals(DicomWriter.UNMARKED, DicomWriter.derived(original, DicomWriter.UNMARKED).getString(Tag.DerivationDescription));
    }

    /**
     * Copie au format précédent : l'en-tête d'avant, les mêmes pixels. Son empreinte a été relevée avec le code de la version
     * {@code 281d014} : {@link DicomPipelineSupport#formatPrecedent} rend donc ce que cette version écrivait, octet pour octet.
     */
    @Test
    void previousFormatIsReproducedExactly() throws Exception {
        byte[] file = DicomFixture.of(phantom(12, 200, 40, 2000, 200), 16, 0).bytes();
        DicomImage original = DicomReaderTest.read(file);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new DicomWriter(() -> uidOf(38)).writeCopy(original, DicomMarking.mark(original.image(), SEED).result(), out);
        byte[] previous = DicomPipelineSupport.formatPrecedent(out.toByteArray(), file);
        assertEquals("cb5051cd79f89a3fe8f53ffe49357ae9318a16893652036c46f523a9ec27d955", java.util.HexFormat.of()
                .formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(previous)));
        assertSamePixels(DicomReaderTest.read(out.toByteArray()).image(), DicomReaderTest.read(previous).image());
    }

    @Test
    void unmarkedCopyKeepsPixelsButIsNeverTheOriginalFile() throws Exception {
        for (int representation : new int[] {0, 1}) {
            DicomFixture f = DicomFixture.of(phantom(12, 200, 40, 2000, 200), 16, representation);
            f.str(0x00090010, "LO", "CREATEUR PRIVE");
            f.raw(0x00091001, "LO", PRIVATE_VALUE);
            f.trailing = TRAILING;
            byte[] file = f.bytes();
            DicomImage original = DicomReaderTest.read(file);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            String uid = new DicomWriter().writeUnmarkedCopy(original, out);
            byte[] bytes = out.toByteArray();
            DicomImage copy = DicomReaderTest.read(bytes);

            assertEquals(uid, copy.sopInstanceUid());
            assertFalse(uid.equals(original.sopInstanceUid()));
            assertFalse(contains(bytes, PRIVATE_VALUE) || contains(bytes, TRAILING));
            assertEquals(original.bitsStored(), copy.bitsStored());
            assertEquals(original.pixelRepresentation(), copy.pixelRepresentation());
            assertEquals(original.image().photometric(), copy.image().photometric());
            for (int i = 0; i < original.image().pixelCount(); i++) {
                assertEquals(original.image().pixel(i), copy.image().pixel(i));
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- SEC-D07

    @org.junit.jupiter.api.Tag("SEC-D07")
    @Test
    void copyIsRebuiltWithoutPrivateElementsNorTrailingBytes() throws Exception {
        PixelImage img = phantom(12, 200, 40, 2000, 200);
        DicomFixture f = DicomFixture.of(img, 16, 0);
        f.str(0x00090010, "LO", "CREATEUR PRIVE");
        f.raw(0x00091001, "LO", PRIVATE_VALUE);
        f.encoded(0x00081110, f.sequence(0x00081110,
                DicomFixture.element(0x00291001, "LO", PRIVATE_VALUE, PRIVATE_VALUE.length, true)));
        f.str(0x00280106, "US", "ab"); // SmallestImagePixelValue (2 octets)
        f.trailing = TRAILING;
        RoundTrip rt = roundTrip(f, SEED);
        assertFalse(rt.marked().result().signedOutput());
        byte[] copy = rt.copyBytes();

        // Préambule nul, signature, syntaxe Explicit VR LE.
        for (int i = 0; i < 128; i++) assertEquals(0, copy[i], "préambule");
        assertEquals("DICM", new String(copy, 128, 4, StandardCharsets.US_ASCII));
        assertEquals(UID.ExplicitVRLittleEndian, rt.copy().transferSyntaxUid());

        // Ni élément privé, ni octets de fin, rien après les données de pixels.
        assertFalse(contains(copy, PRIVATE_VALUE));
        assertFalse(contains(copy, TRAILING));
        Attributes[] fmi = new Attributes[1];
        long[] end = new long[1];
        Attributes ds = parse(copy, fmi, end);
        assertEquals(copy.length, end[0], "octets après les données de pixels");
        Set<Integer> tags = new HashSet<>();
        collectTags(ds, tags);
        for (int tag : tags) assertEquals(0, (tag >>> 16) & 1, "élément privé");
        assertFalse(ds.contains(Tag.SmallestImagePixelValue));

        // Nouveau SOPInstanceUID, repris dans les méta-informations.
        assertTrue(rt.newUid().startsWith("2.25."));
        assertTrue(rt.newUid().length() <= 64);
        assertNotEquals(rt.original().sopInstanceUid(), rt.newUid());
        assertEquals(rt.newUid(), ds.getString(Tag.SOPInstanceUID));
        assertEquals(rt.newUid(), fmi[0].getString(Tag.MediaStorageSOPInstanceUID));

        // Tous les autres attributs identiques (en dehors des éléments retirés et du SOPInstanceUID).
        Attributes expected = derivedHeader(rt.original());
        expected.setString(Tag.SOPInstanceUID, org.dcm4che3.data.VR.UI, rt.newUid());
        assertEquals(expected, ds);

        // Pixels : identiques sauf dans la RONI ; ROI identique ; PSNR ≥ 40 dB.
        RoniProfile profile = rt.marked().session().profile();
        PixelImage o = rt.original().image();
        PixelImage c = rt.copy().image();
        int changed = 0;
        for (int i = 0; i < o.pixelCount(); i++) {
            if (o.pixel(i) != c.pixel(i)) {
                assertTrue(profile.inRoni(i), "pixel de ROI modifié");
                changed++;
            }
        }
        assertTrue(changed > 0);
        assertTrue(DicomMarking.psnr(o, c) >= 40.0);
        assertSamePixels(rt.marked().result().image(), c);
    }

    @Test
    void implicitOriginalIsWrittenExplicit() throws Exception {
        PixelImage img = phantom(12, 200, 40, 2000, 200);
        DicomFixture ref = DicomFixture.of(img, 16, 0);
        DicomFixture implicit = DicomFixture.of(img, 16, 0);
        implicit.transferSyntax = DicomFixture.IMPLICIT_LE;
        implicit.elements.clear();
        DicomReaderTest.reencode(ref, implicit);
        RoundTrip rt = roundTrip(implicit, SEED + 1);
        assertEquals(DicomFixture.IMPLICIT_LE, rt.original().transferSyntaxUid());
        assertEquals(UID.ExplicitVRLittleEndian, rt.copy().transferSyntaxUid());
        assertSamePixels(rt.marked().result().image(), rt.copy().image());
    }

    /** Fichier d'entrée dans la syntaxe donnée ; une syntaxe acceptée sans fichier de test fait échouer le test. */
    private static DicomFixture inSyntax(String syntax, PixelImage img) throws Exception {
        DicomFixture explicit = DicomFixture.of(img, 16, 0);
        return switch (syntax) {
            case DicomFixture.EXPLICIT_LE -> explicit;
            case DicomFixture.IMPLICIT_LE -> {
                DicomFixture implicit = DicomFixture.of(img, 16, 0);
                implicit.transferSyntax = DicomFixture.IMPLICIT_LE;
                implicit.elements.clear();
                DicomReaderTest.reencode(explicit, implicit);
                yield implicit;
            }
            default -> throw new AssertionError("syntaxe acceptée sans aller-retour : " + syntax);
        };
    }

    /** UID {@code 2.25.<entier>} de {@code digits} chiffres (39 au plus, comme un UUID). */
    private static String uidOf(int digits) {
        return DicomWriter.UUID_ROOT + "3".repeat(digits);
    }

    @Test
    void everyWrittenCopyIsReadableForEverySyntaxAndUidLength() throws Exception {
        PixelImage img = phantom(12, 200, 40, 2000, 200);
        for (String syntax : DicomReader.ACCEPTED_TRANSFER_SYNTAXES) {
            DicomImage original = DicomReaderTest.read(inSyntax(syntax, img).bytes());
            assertEquals(syntax, original.transferSyntaxUid());
            EmbeddingResult marked = DicomMarking.mark(original.image(), SEED).result();
            for (int digits = 1; digits <= 39; digits++) {
                String uid = uidOf(digits);
                DicomWriter writer = new DicomWriter(() -> uid);
                ByteArrayOutputStream plain = new ByteArrayOutputStream();
                ByteArrayOutputStream copy = new ByteArrayOutputStream();
                ByteArrayOutputStream research = new ByteArrayOutputStream();
                byte[] pseudonym = java.util.Arrays.copyOf(new byte[] {(byte) digits}, 16);
                assertEquals(uid, writer.writeUnmarkedCopy(original, plain));
                assertEquals(uid, writer.writeCopy(original, marked, copy));
                assertEquals(uid, writer.writeResearchCopy(original, marked, u -> pseudonym, research));
                assertReadable(plain.toByteArray(), uid, original.image());
                assertReadable(copy.toByteArray(), uid, marked.image());
                assertReadable(research.toByteArray(), uid, marked.image());
            }
        }
    }

    private static void assertReadable(byte[] file, String uid, PixelImage pixels) throws Exception {
        DicomImage read = DicomReaderTest.read(file);
        assertEquals(UID.ExplicitVRLittleEndian, read.transferSyntaxUid());
        assertEquals(uid, read.sopInstanceUid());
        assertSamePixels(pixels, read.image());
    }

    /**
     * Un UID remplacé comme du texte par un UID d'une autre longueur donne un fichier mal formé (longueurs des éléments fausses),
     * que la lecture refuse ; la réécriture DICOM donne un fichier lisible.
     */
    @Test
    void textualUidReplacementBreaksTheFileButRewritingDoesNot() throws Exception {
        DicomImage original = DicomReaderTest.read(DicomFixture.of(phantom(12, 200, 40, 2000, 200), 16, 0).bytes());
        for (int[] digits : new int[][] {{39, 37}, {37, 39}, {38, 36}}) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            new DicomWriter(() -> uidOf(digits[0])).writeUnmarkedCopy(original, out);
            byte[] file = out.toByteArray();
            byte[] text = new String(file, StandardCharsets.ISO_8859_1).replace(uidOf(digits[0]), uidOf(digits[1]))
                    .getBytes(StandardCharsets.ISO_8859_1);
            DicomRejectedException e = assertThrows(DicomRejectedException.class, () -> DicomReaderTest.read(text));
            assertEquals(DicomRejectedException.Reason.UNSUPPORTED_TRANSFER_SYNTAX, e.reason());
            assertReadable(DicomPipelineSupport.sousIdentifiant(file, uidOf(digits[1])), uidOf(digits[1]), original.image());
        }
    }

    @Test
    void nonMarkableOriginalIsRefused() throws Exception {
        DicomFixture f = DicomFixture.of(phantom(12, 200, 40, 2000, 200), 16, 0);
        DicomImage markable = DicomReaderTest.read(f.bytes());
        EmbeddingResult result = DicomMarking.mark(markable.image(), SEED).result();
        f.str(0x00280301, "CS", "YES");
        DicomImage burned = DicomReaderTest.read(f.bytes());
        assertThrows(IllegalArgumentException.class,
                () -> new DicomWriter().writeCopy(burned, result, new ByteArrayOutputStream()));
    }

    // ---------------------------------------------------------------------------------------------- mode signé

    @Test
    void signedCopyTwelveBitsZeroBackground() throws Exception {
        assertSignedRoundTrip(DicomFixture.of(phantom(12, 0, 0, 2000, 200), 16, 0), 12, 0);
    }

    @Test
    void signedCopyEightBitsZeroBackground() throws Exception {
        RoundTrip rt = assertSignedRoundTrip(DicomFixture.of(phantom(8, 0, 0, 153, 12), 8, 0), 8, 0);
        assertEquals(8, rt.original().bitsAllocated());
    }

    @Test
    void signedCopyOfSignedOriginal() throws Exception {
        // Original signé dont le fond est au minimum stockable (−2 048 en 12 bits) : même cas que le fond à 0.
        assertSignedRoundTrip(DicomFixture.of(phantom(12, 0, 0, 2000, 200), 16, 1), 12, 1);
    }

    private static RoundTrip assertSignedRoundTrip(DicomFixture f, int b, int pr) throws Exception {
        // Valeur de remplissage au-dessus du corps et loin du fond marqué (une valeur proche de 0 serait atteinte par
        // le marquage du fond et rendrait le masque instable) : la RONI n'est pas réduite, et la réécriture en SS est
        // vérifiée.
        int padding = b == 8 ? 250 : 3000;
        if (pr == 1) f.ss(0x00280120, padding - (1 << (b - 1))); else f.us(0x00280120, padding);
        RoundTrip rt = roundTrip(f, SEED + b + pr);
        EmbeddingResult result = rt.marked().result();
        assertTrue(result.signedOutput(), "mode signé attendu");
        DicomImage copy = rt.copy();

        // Attributs signés 1 / 16 / 16 / 15 ; le reste de l'interprétation identique.
        assertEquals(1, copy.pixelRepresentation());
        assertEquals(16, copy.bitsAllocated());
        assertEquals(16, copy.bitsStored());
        assertEquals(15, copy.highBit());
        Attributes expected = derivedHeader(rt.original());
        expected.setString(Tag.SOPInstanceUID, org.dcm4che3.data.VR.UI, rt.newUid());
        expected.setInt(Tag.PixelRepresentation, org.dcm4che3.data.VR.US, 1);
        expected.setInt(Tag.BitsAllocated, org.dcm4che3.data.VR.US, 16);
        expected.setInt(Tag.BitsStored, org.dcm4che3.data.VR.US, 16);
        expected.setInt(Tag.HighBit, org.dcm4che3.data.VR.US, 15);
        expected.setInt(Tag.PixelPaddingValue, org.dcm4che3.data.VR.SS,
                rt.original().pixelPaddingValue().getAsInt());
        assertEquals(expected, copy.dataset());
        assertEquals(rt.original().pixelPaddingValue(), copy.pixelPaddingValue());

        // Valeurs négatives relues correctement ; valeurs dans le domaine de l'émission identiques.
        PixelImage verify = copy.signedCopyImage(b, pr);
        PixelImage marked = result.image();
        int negatives = 0;
        for (int i = 0; i < marked.pixelCount(); i++) {
            if (copy.image().pixel(i) - copy.storedValueOffset() < 0) negatives++;
        }
        assertTrue(negatives > 0, "valeurs stockées négatives attendues");
        assertSamePixels(marked, verify);

        // Mêmes blocs W, S, F que la copie émise, avec le B du registre.
        Partitions p = rt.marked().session().partitions();
        assertArrayEquals(rt.marked().s(), LsbChannel.reader(verify, p).readS());
        assertArrayEquals(rt.marked().w(), LsbChannel.reader(verify, p).readW());
        FBlockReader fromCopy = FBlockReader.of(verify, p, b);
        FBlockReader fromEmission = FBlockReader.of(marked, p, b);
        int[] idx = rt.marked().fIndices();
        for (int k = 0; k < idx.length; k++) {
            assertArrayEquals(fromEmission.read(idx[k], rt.marked().dither()[k]),
                    fromCopy.read(idx[k], rt.marked().dither()[k]));
        }
        return rt;
    }

    private static void assertSamePixels(PixelImage expected, PixelImage actual) {
        assertEquals(expected.pixelCount(), actual.pixelCount());
        for (int i = 0; i < expected.pixelCount(); i++) {
            if (expected.pixel(i) != actual.pixel(i)) {
                assertEquals(expected.pixel(i), actual.pixel(i), "pixel " + i);
            }
        }
    }
}
