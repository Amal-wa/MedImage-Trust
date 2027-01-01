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

@DisplayName("SEC-D06 : en-tête d'un export de recherche, liste d'autorisation stricte MIT-RECH-v2")
class ResearchHeaderTest {

    /** Présent dans toutes les valeurs identifiantes des fichiers de test. */
    private static final String NEEDLE = "NOMSYNTHETIQUE";
    private static final String DATE = "19700102";

    /** Tout ce que contient un export du fichier de test, hors méta-informations et pixels : rien d'autre ne sort. */
    private static final Set<Integer> EXPORTED = Set.of(Tag.ImageType, Tag.SOPClassUID, Tag.SOPInstanceUID, Tag.StudyDate,
            Tag.StudyTime, Tag.AccessionNumber, Tag.Modality, Tag.ReferringPhysicianName, Tag.PatientName, Tag.PatientID,
            Tag.PatientBirthDate, Tag.PatientSex, Tag.PatientIdentityRemoved, Tag.DeidentificationMethod,
            Tag.StudyInstanceUID, Tag.SeriesInstanceUID, Tag.StudyID, Tag.FrameOfReferenceUID, Tag.SamplesPerPixel,
            Tag.PhotometricInterpretation, Tag.Rows, Tag.Columns, Tag.BitsAllocated, Tag.BitsStored, Tag.HighBit,
            Tag.PixelRepresentation, Tag.WindowCenter, Tag.WindowWidth, Tag.RescaleIntercept, Tag.RescaleSlope,
            Tag.RescaleType, Tag.LongitudinalTemporalInformationModified);

    private static Set<Integer> tags(Attributes ds) {
        Set<Integer> tags = new java.util.HashSet<>();
        for (int tag : ds.tags()) {
            tags.add(tag);
        }
        return tags;
    }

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

    @org.junit.jupiter.api.Tag("SEC-D06")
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
        assertEquals("MIT-RECH-v2", ds.getString(Tag.DeidentificationMethod));
        assertEquals("US", ds.getString(Tag.RescaleType), "texte libre remplacé");
        assertArrayEquals(new String[] {"DERIVED", "SECONDARY"}, ds.getStrings(Tag.ImageType));
        assertEquals(EXPORTED, tags(ds));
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
                },
                ds -> ds.newSequence(Tag.ModalityLUTSequence, 1).add(new Attributes()),
                ds -> ds.setString(Tag.StudyInstanceUID, VR.UI, "2.25." + NEEDLE),
                ds -> ds.setString(Tag.ImageType, VR.CS, "DERIVED", "SECONDARY", NEEDLE),
                ds -> ds.setString(Tag.KVP, VR.DS, "120"),
                ds -> ds.setString(Tag.StudyDate, VR.DA, DATE),
                ds -> ds.setString(Tag.WindowCenter, VR.DS, DATE));
        for (var residue : residues) {
            Attributes ds = ResearchHeader.clean(source, p);
            residue.accept(ds);
            var e = assertThrows(ResearchHeader.ResidualIdentifierException.class, () -> ResearchHeader.check(ds));
            assertFalse(e.getMessage().contains(NEEDLE));
        }
    }

    /** Séquence imbriquée sur {@code depth} niveaux, un nom, une date et une balise privée à chaque niveau. */
    private static Attributes trappedItem(int depth) {
        Attributes item = new Attributes();
        item.setString(Tag.PersonName, VR.PN, NEEDLE);
        item.setString(Tag.TextValue, VR.UT, NEEDLE);
        item.setString(Tag.Date, VR.DA, DATE);
        item.setString(Tag.DateTime, VR.DT, DATE + "101112");
        item.setString("CREATEUR", 0x00091001, VR.LO, NEEDLE);
        if (depth > 1) {
            item.newSequence(Tag.ContentSequence, 1).add(trappedItem(depth - 1));
            item.newSequence(Tag.ReferencedImageSequence, 1).add(trappedItem(depth - 1));
        }
        return item;
    }

    private static void assertNothingLeaks(Attributes ds) throws Exception {
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        try (var out = new org.dcm4che3.io.DicomOutputStream(raw, org.dcm4che3.data.UID.ExplicitVRLittleEndian)) {
            out.writeDataset(null, ds);
        }
        String text = raw.toString(StandardCharsets.ISO_8859_1);
        assertFalse(text.contains(NEEDLE), "nom");
        assertFalse(text.contains(DATE) || text.contains("101112") || text.contains("054Y"), "date, heure ou âge");
        for (int tag : ds.tags()) {
            assertFalse((tag >>> 16 & 1) == 1, "balise privée");
            assertFalse(ds.getVR(tag) == VR.SQ, "séquence");
        }
    }

    @org.junit.jupiter.api.Tag("SEC-D06")
    @Test
    @DisplayName("Piège : tous les attributs du dictionnaire DICOM remplis d'un nom, d'une date ou d'une séquence, rien ne sort")
    void everyAttributeTrapped() throws Exception {
        Attributes clean = parse(DicomFixture.of(phantom(1, 12), 16, 0).bytes());
        Attributes trapped = new Attributes(clean);
        int traps = 0;
        for (java.lang.reflect.Field field : Tag.class.getFields()) {
            if (field.getType() != int.class) {
                continue; // couples date et heure de dcm4che : leurs deux attributs sont déjà parcourus
            }
            int tag = field.getInt(null);
            int group = tag >>> 16;
            VR vr = org.dcm4che3.data.ElementDictionary.vrOf(tag, null);
            // Pixels et groupes de fichier : jamais dans le jeu de données ; attributs gardés : testés un par un plus bas.
            if (group < 8 || group >= 0x7FE0 || clean.contains(tag) && tag != Tag.Manufacturer
                    || tag == Tag.ModalityLUTSequence || tag == Tag.BurnedInAnnotation
                    || tag == Tag.RecognizableVisualFeatures || GUARDED.contains(tag)) {
                continue;
            }
            switch (vr) {
                case SQ -> trapped.newSequence(tag, 1).add(trappedItem(3));
                case DA, IS, DS -> trapped.setString(tag, vr, DATE);
                case DT -> trapped.setString(tag, vr, DATE + "101112");
                case TM -> trapped.setString(tag, vr, "101112");
                case AS -> trapped.setString(tag, vr, "054Y");
                case UI -> trapped.setString(tag, vr, "1.2." + DATE);
                case OB, OW, UN, OD, OF, OL, OV -> trapped.setBytes(tag, vr, (NEEDLE + NEEDLE.charAt(0) + "X")
                        .getBytes(StandardCharsets.US_ASCII));
                case US, SS, UL, SL, FL, FD, AT, SV, UV -> trapped.setBytes(tag, vr,
                        DATE.getBytes(StandardCharsets.US_ASCII));
                default -> trapped.setString(tag, vr, NEEDLE);
            }
            traps++;
        }
        for (int element = 0x1001; element < 0x1040; element++) {
            trapped.setString("CREATEUR " + NEEDLE, 0x00090000 | element, VR.LO, NEEDLE);
            trapped.setBytes("AUTRE", 0x00290000 | element, VR.UN, NEEDLE.getBytes(StandardCharsets.US_ASCII));
        }
        assertTrue(traps > 3000, "pièges posés : " + traps);
        Attributes out = ResearchHeader.clean(trapped, u -> pseudonym("p", u));
        out.setString(Tag.SOPInstanceUID, VR.UI, DicomWriter.newUid());
        ResearchHeader.check(out);
        assertNothingLeaks(out);
        Set<Integer> expected = new java.util.HashSet<>(EXPORTED);
        expected.remove(Tag.RescaleType); // absent du fichier de base
        assertEquals(expected, tags(out));
    }

    /** Attributs gardés absents du fichier de base. */
    private static final Set<Integer> GUARDED = Set.of(Tag.PixelPaddingValue, Tag.PixelPaddingRangeLimit, Tag.PixelSpacing,
            Tag.ImagerPixelSpacing, Tag.PixelAspectRatio, Tag.RescaleType, Tag.VOILUTFunction, Tag.PresentationLUTShape,
            Tag.LossyImageCompression);

    @Test
    @DisplayName("Piège : nom, date ou trop de valeurs dans un attribut gardé, export annulé ; unité libre remplacée par « US »")
    void trappedInKeptAttribute() throws Exception {
        Function<String, byte[]> p = u -> pseudonym("p", u);
        Attributes source = parse(DicomFixture.of(phantom(1, 12), 16, 0).bytes());
        List<java.util.function.Consumer<Attributes>> traps = List.of(
                ds -> ds.setString(Tag.SOPClassUID, VR.UI, "1.2." + DATE),
                ds -> ds.setString(Tag.Modality, VR.CS, NEEDLE),
                ds -> ds.setString(Tag.PhotometricInterpretation, VR.CS, NEEDLE),
                ds -> ds.setString(Tag.PixelSpacing, VR.DS, NEEDLE, "0.5"),
                ds -> ds.setString(Tag.PixelSpacing, VR.DS, "0.5", DATE),
                ds -> ds.setString(Tag.PixelSpacing, VR.LO, "0.5", "0.5 " + NEEDLE),
                ds -> ds.setString(Tag.ImagerPixelSpacing, VR.DS, "0.5"),
                ds -> ds.setString(Tag.PixelAspectRatio, VR.IS, "1", DATE),
                ds -> ds.setString(Tag.WindowCenter, VR.DS, DATE),
                ds -> ds.setString(Tag.WindowWidth, VR.DS, "1", "2", "3", "4", "5", "6", "7", "8", "9"),
                ds -> ds.setString(Tag.RescaleSlope, VR.LO, NEEDLE),
                ds -> ds.setString(Tag.RescaleIntercept, VR.DS, DATE),
                ds -> ds.setString(Tag.VOILUTFunction, VR.CS, NEEDLE),
                ds -> ds.setString(Tag.PresentationLUTShape, VR.CS, NEEDLE),
                ds -> ds.setString(Tag.LossyImageCompression, VR.CS, NEEDLE),
                ds -> ds.setString(Tag.Rows, VR.LO, NEEDLE),
                ds -> ds.newSequence(Tag.PixelSpacing, 1).add(trappedItem(2)),
                ds -> ds.newSequence(Tag.ModalityLUTSequence, 1).add(trappedItem(1)));
        for (int i = 0; i < traps.size(); i++) {
            Attributes ds = new Attributes(source);
            traps.get(i).accept(ds);
            var e = assertThrows(ResearchHeader.ResidualIdentifierException.class, () -> ResearchHeader.clean(ds, p), "piège " + i);
            assertFalse(e.getMessage().contains(NEEDLE));
        }
        Attributes unit = new Attributes(source);
        unit.setString(Tag.RescaleType, VR.LO, NEEDLE);
        assertEquals("US", ResearchHeader.clean(unit, p).getString(Tag.RescaleType));
    }

    @ParameterizedTest(name = "« {0} »")
    @ValueSource(strings = {"YES", "yes", "Y", "UNKNOWN"})
    @DisplayName("Texte incrusté ou visage reconnaissable : toute valeur autre que « NO » annule l'export")
    void identifyingPixels(String value) throws Exception {
        Attributes source = parse(DicomFixture.of(phantom(1, 12), 16, 0).bytes());
        for (int tag : new int[] {Tag.BurnedInAnnotation, Tag.RecognizableVisualFeatures}) {
            Attributes ds = new Attributes(source);
            ds.setString(tag, VR.CS, value);
            assertThrows(ResearchHeader.ResidualIdentifierException.class,
                    () -> ResearchHeader.clean(ds, u -> pseudonym("p", u)));
            ds.setString(tag, VR.CS, "NO");
            assertFalse(ResearchHeader.clean(ds, u -> pseudonym("p", u)).contains(tag));
        }
    }

    @Test
    @DisplayName("Aucune référence à la source : ni son identifiant, ni séquence, ni description, même si l'original en portait")
    void noReferenceToTheSource() throws Exception {
        String original = "2.25.31415926535897932384626433";
        String older = "2.25.271828182845904523536028747";
        DicomFixture f = identified(phantom(5, 12), 0);
        f.str(Tag.SOPInstanceUID, "UI", original);
        f.str(Tag.DerivationDescription, "ST", "Derive de " + original);
        byte[] uid = older.getBytes(StandardCharsets.US_ASCII);
        f.encoded(Tag.SourceImageSequence, f.sequence(Tag.SourceImageSequence,
                DicomFixture.element(Tag.ReferencedSOPInstanceUID, "UI", uid, uid.length, true)));
        byte[] file = export(f, 11, "p");
        String raw = new String(file, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains(original) || raw.contains(older) || raw.contains("MedImage-Trust : "));
        for (int tag : new int[] {Tag.SourceImageSequence, Tag.DerivationDescription, Tag.ReferencedImageSequence}) {
            assertFalse(parse(file).contains(tag));
        }
        assertEquals(EXPORTED, tags(parse(file)));

        // Le contrôle bloque une référence qu'une erreur de code ajouterait.
        Attributes ds = ResearchHeader.clean(DicomReaderTest.read(f.bytes()).dataset(), u -> pseudonym("p", u));
        ds.setString(Tag.SOPInstanceUID, VR.UI, DicomWriter.newUid());
        ResearchHeader.check(ds);
        ds.newSequence(Tag.SourceImageSequence, 1).add(new Attributes());
        assertThrows(ResearchHeader.ResidualIdentifierException.class, () -> ResearchHeader.check(ds));
    }

    @Test
    @DisplayName("Fichier piégé complet : préambule, méta-informations, balises privées, séquences imbriquées")
    void trappedFile() throws Exception {
        DicomFixture f = identified(phantom(3, 12), 0);
        byte[] needle = NEEDLE.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(needle, 0, f.preamble, 0, needle.length);
        f.str(Tag.KVP, "DS", "120");
        f.str(Tag.BodyPartExamined, "CS", NEEDLE);
        f.str(Tag.PatientOrientation, "CS", NEEDLE);
        f.str(Tag.ScanOptions, "CS", NEEDLE);
        f.str(Tag.SeriesNumber, "IS", DATE);
        f.str(Tag.AcquisitionDateTime, "DT", DATE + "101112");
        f.str(0x00091003, "UN", NEEDLE);
        byte[] name = f.element(Tag.PersonName, "PN", (NEEDLE + "^X").getBytes(StandardCharsets.US_ASCII), NEEDLE.length() + 2);
        byte[] nested = f.sequence(Tag.ContentSequence, f.sequence(Tag.ContentSequence, name));
        f.encoded(Tag.ContentSequence, nested);
        byte[] file = export(f, 7, "p");
        String raw = new String(file, StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains(NEEDLE) || raw.contains(DATE));
        assertEquals(EXPORTED, tags(parse(file)));
    }
}
