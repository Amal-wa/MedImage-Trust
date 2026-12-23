package tn.medimagetrust.dicom;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;

import org.dcm4che3.data.Attributes;
import org.dcm4che3.data.Tag;
import org.dcm4che3.data.VR;
import org.dcm4che3.io.DicomInputStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PixelImage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("SEC-D06 : en-tête d'un export de recherche, liste MIT-RECH-v1")
class ResearchHeaderTest {

    /** Présent dans toutes les valeurs identifiantes des fichiers de test. */
    private static final String NEEDLE = "NOMSYNTHETIQUE";
    private static final String DATE = "19700102";

    private static byte[] pseudonym(String context, String uid) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-256")
                    .digest((context + uid).getBytes(StandardCharsets.US_ASCII)), 16);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static PixelImage phantom(long seed, int bits) {
        return Phantoms.build(new Phantoms.Spec(512, 512, bits, Photometric.MONOCHROME2, 200 >> (12 - bits), 40 >> (12 - bits),
                2000 >> (12 - bits), 200 >> (12 - bits), 256, 256, 150, 190), seed).image();
    }

    /** Fichier dont presque tous les attributs d'identité, de lieu, de date et de texte libre sont remplis. */
    private static DicomFixture identified(PixelImage image, int representation) {
        DicomFixture f = DicomFixture.of(image, 16, representation);
        for (int tag : new int[] {Tag.PatientName, Tag.ReferringPhysicianName, Tag.PerformingPhysicianName,
                Tag.OperatorsName, Tag.PhysiciansOfRecord, Tag.NameOfPhysiciansReadingStudy, Tag.OtherPatientNames}) {
            f.str(tag, "PN", NEEDLE + "^X");
        }
        for (int tag : new int[] {Tag.PatientID, Tag.InstitutionName, Tag.Manufacturer, Tag.StudyDescription,
                Tag.SeriesDescription, Tag.ManufacturerModelName, Tag.DeviceSerialNumber, Tag.ProtocolName,
                Tag.SoftwareVersions, Tag.InstitutionalDepartmentName, Tag.OtherPatientIDs}) {
            f.str(tag, "LO", NEEDLE);
        }
        for (int tag : new int[] {Tag.AccessionNumber, Tag.StudyID, Tag.StationName}) {
            f.str(tag, "SH", NEEDLE);
        }
        f.str(Tag.InstitutionAddress, "ST", NEEDLE);
        f.str(Tag.DerivationDescription, "ST", NEEDLE);
        f.str(Tag.PatientComments, "LT", NEEDLE);
        f.str(Tag.ImageComments, "LT", NEEDLE);
        for (int tag : new int[] {Tag.StudyDate, Tag.SeriesDate, Tag.AcquisitionDate, Tag.ContentDate,
                Tag.PatientBirthDate}) {
            f.str(tag, "DA", DATE);
        }
        f.str(Tag.StudyTime, "TM", "101112");
        f.str(Tag.PatientSex, "CS", "F");
        f.str(Tag.PatientAge, "AS", "054Y");
        f.str(Tag.RescaleType, "LO", NEEDLE);
        f.str(Tag.FrameOfReferenceUID, "UI", "2.25.13");
        f.str(Tag.ImageType, "CS", "ORIGINAL\\PRIMARY\\AXIAL\\" + NEEDLE);
        f.str(0x00090010, "LO", NEEDLE);
        f.str(0x00091001, "LO", NEEDLE);
        f.str(0x00091002, "LO", NEEDLE);
        byte[] inner = NEEDLE.getBytes(StandardCharsets.US_ASCII);
        f.encoded(Tag.RequestAttributesSequence, f.sequence(Tag.RequestAttributesSequence,
                DicomFixture.element(Tag.RequestedProcedureDescription, "LO", inner, inner.length, true)));
        return f;
    }

    private static byte[] export(DicomFixture f, long seed, String context) throws Exception {
        DicomImage original = DicomReaderTest.read(f.bytes());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String uid = new DicomWriter().writeResearchCopy(original, DicomMarking.mark(original.image(), seed).result(),
                u -> pseudonym(context, u), out);
        DicomImage copy = DicomReaderTest.read(out.toByteArray());
        assertEquals(uid, copy.sopInstanceUid());
        ResearchHeader.requireClean(copy);
        return out.toByteArray();
    }

    private static Attributes parse(byte[] file) throws Exception {
        try (DicomInputStream in = new DicomInputStream(new ByteArrayInputStream(file))) {
            return in.readDatasetUntilPixelData();
        }
    }

    private static void visit(Attributes ds, Set<String> seen) {
        for (int tag : ds.tags()) {
            assertFalse(org.dcm4che3.util.TagUtils.isPrivateTag(tag), "attribut privé");
            assertFalse((tag >>> 16 & 0xFF00) == 0x6000, "overlay");
            if (ds.getVR(tag) == VR.SQ) {
                ds.getSequence(tag).forEach(item -> visit(item, seen));
            } else if (!ds.getVR(tag).isIntType() && ds.containsValue(tag)) {
                String[] values = ds.getStrings(tag);
                seen.addAll(values == null ? List.of() : List.of(values));
            }
        }
    }

    @ParameterizedTest(name = "export {0}")
    @ValueSource(ints = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19})
    @DisplayName("20 exports : tous les attributs parcourus, aucun identifiant, date, texte libre ni attribut privé")
    void twentyExports(int n) throws Exception {
        DicomFixture f = identified(phantom(n, 10 + n % 3), n & 1);
        byte[] file = export(f, n, "p" + n);
        String raw = new String(file, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains(NEEDLE));
        Attributes ds = parse(file);
        Set<String> values = new TreeSet<>();
        visit(ds, values);
        assertTrue(values.stream().noneMatch(v -> v.contains(DATE) || v.equals("101112") || v.equals("054Y")
                || v.startsWith("2.25.1") && v.length() < 10), values::toString);
        for (int tag : new int[] {Tag.PatientName, Tag.PatientID, Tag.PatientBirthDate, Tag.PatientSex, Tag.StudyDate,
                Tag.StudyTime, Tag.StudyID, Tag.AccessionNumber, Tag.ReferringPhysicianName}) {
            assertTrue(ds.contains(tag) && !ds.containsValue(tag), "exigé par la norme, sans valeur");
        }
        assertEquals("YES", ds.getString(Tag.PatientIdentityRemoved));
        assertEquals("MIT-RECH-v1", ds.getString(Tag.DeidentificationMethod));
        assertEquals("US", ds.getString(Tag.RescaleType), "texte libre remplacé");
        assertArrayEquals(new String[] {"ORIGINAL", "PRIMARY", "AXIAL"}, ds.getStrings(Tag.ImageType));
    }

    @Test
    @DisplayName("SEC-M03 : attributs d'interprétation identiques à ceux de la copie clinique, pixels identiques")
    void interpretationIsKept() throws Exception {
        DicomFixture f = DicomFixture.of(phantom(1, 12), 16, 1);
        f.str(Tag.PixelSpacing, "DS", "0.5\\0.5");
        f.str(Tag.RescaleType, "LO", "HU");
        DicomWriterTest.RoundTrip clinical = DicomWriterTest.roundTrip(f, 5);
        byte[] research = export(f, 5, "p");
        Attributes a = parse(clinical.copyBytes());
        Attributes b = parse(research);
        for (int tag : new int[] {Tag.Rows, Tag.Columns, Tag.BitsAllocated, Tag.BitsStored, Tag.HighBit,
                Tag.PixelRepresentation, Tag.PhotometricInterpretation, Tag.SamplesPerPixel, Tag.RescaleSlope,
                Tag.RescaleIntercept, Tag.RescaleType, Tag.WindowCenter, Tag.WindowWidth, Tag.PixelSpacing, Tag.Modality,
                Tag.SOPClassUID}) {
            assertTrue(b.containsValue(tag));
            assertEquals(a.getString(tag), b.getString(tag));
        }
        PixelImage x = clinical.copy().image();
        PixelImage y = DicomReaderTest.read(research).image();
        for (int i = 0; i < x.pixelCount(); i++) {
            assertEquals(x.pixel(i), y.pixel(i));
        }
    }

    @Test
    @DisplayName("UID : même pseudonyme dans un protocole, autre pseudonyme dans un autre, SOP toujours neuf")
    void uidsAreRemapped() throws Exception {
        DicomFixture f = identified(phantom(1, 12), 0);
        Attributes a = parse(export(f, 1, "p"));
        Attributes b = parse(export(f, 2, "p"));
        Attributes c = parse(export(f, 1, "q"));
        for (int tag : new int[] {Tag.StudyInstanceUID, Tag.SeriesInstanceUID, Tag.FrameOfReferenceUID}) {
            assertTrue(a.getString(tag).matches("2\\.25\\.[0-9]{20,39}"), a.getString(tag));
            assertEquals(a.getString(tag), b.getString(tag));
            assertNotEquals(a.getString(tag), c.getString(tag));
        }
        assertNotEquals(a.getString(Tag.StudyInstanceUID), a.getString(Tag.SeriesInstanceUID));
        assertNotEquals(a.getString(Tag.SOPInstanceUID), b.getString(Tag.SOPInstanceUID));
        assertNull(a.getString(Tag.Manufacturer));
    }

    @Test
    @DisplayName("Contrôle : attribut hors liste, identité non vide ou UID d'origine → export bloqué, message sans valeur")
    void residualIdentifierBlocks() throws Exception {
        Function<String, byte[]> p = u -> pseudonym("p", u);
        Attributes source = parse(DicomFixture.of(phantom(1, 12), 16, 0).bytes());
        ResearchHeader.check(ResearchHeader.clean(source, p));
        List<java.util.function.Consumer<Attributes>> residues = List.of(
                ds -> ds.setString(Tag.PatientName, VR.PN, NEEDLE),
                ds -> ds.setString(Tag.InstitutionName, VR.LO, NEEDLE),
                ds -> ds.setString("CREATEUR", 0x00091001, VR.LO, NEEDLE),
                ds -> ds.setString(Tag.StudyInstanceUID, VR.UI, "1.2.3"),
                ds -> ds.setString(Tag.RescaleType, VR.LO, NEEDLE),
                ds -> ds.remove(Tag.PatientIdentityRemoved),
                ds -> {
                    Attributes item = new Attributes();
                    item.setString(Tag.LUTExplanation, VR.LO, NEEDLE);
                    ds.newSequence(Tag.VOILUTSequence, 1).add(item);
                });
        for (var residue : residues) {
            Attributes ds = ResearchHeader.clean(source, p);
            residue.accept(ds);
            var e = assertThrows(ResearchHeader.ResidualIdentifierException.class, () -> ResearchHeader.check(ds));
            assertFalse(e.getMessage().contains(NEEDLE));
        }
    }
}
