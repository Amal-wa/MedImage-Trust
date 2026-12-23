package tn.medimagetrust.dicom;

import org.dcm4che3.data.Attributes;
import org.dcm4che3.data.Tag;
import org.dcm4che3.data.VR;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * En-tête d'un export de recherche (SEC-D06), liste d'autorisation stricte versionnée {@value #VERSION}.
 *
 * <p>Un fichier neuf est construit : seuls les attributs de {@link #RULES}, nécessaires pour lire l'image, y sont recopiés,
 * et seulement si leur valeur a le type et la plage attendus. Tout le reste est absent, connu ou non : textes, dates,
 * paramètres d'acquisition, balises privées, toutes les séquences.</p>
 * <ul>
 *   <li>Valeur inattendue dans un attribut gardé (un nom dans un champ numérique, par exemple) : export annulé.</li>
 *   <li>Table de correspondance {@code ModalityLUTSequence} : export annulé. Sans elle, les valeurs changeraient de sens ;
 *       avec elle, une séquence de données libres sortirait.</li>
 *   <li>Attributs d'identité et d'étude exigés présents par la norme (type 2) : écrits sans valeur.</li>
 *   <li>UID d'étude, de série et de repère : pseudonyme constant pour un même protocole ; UID de l'instance tiré au
 *       hasard par {@link DicomWriter}.</li>
 * </ul>
 * <p>{@link #check} relit le résultat avec la même liste. Aucune conformité à DICOM PS3.15 n'est revendiquée : voir
 * {@code middleware/api/docs/dicom.md}.</p>
 */
public final class ResearchHeader {

    /** Version de la liste, écrite dans {@code DeidentificationMethod (0012,0063)}. */
    public static final String VERSION = "MIT-RECH-v2";

    /** En-tête non exportable : l'export est annulé. Message fixe, sans nom ni valeur d'attribut. */
    public static final class ResidualIdentifierException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ResidualIdentifierException() {
            super("Identifiant résiduel dans l'en-tête", null, false, false);
        }
    }

    /** Représentation écrite et valeurs permises d'un attribut gardé. */
    private record Rule(VR vr, Predicate<String[]> values) {
    }

    private static final Pattern DECIMAL = Pattern.compile("[+-]?[0-9]{1,15}(\\.[0-9]{0,14})?([eE][+-]?[0-9]{1,2})?");

    /** Classes d'objets à une image des modalités acceptées à l'import (CR, DX, MG, CT, MR) et capture secondaire. */
    private static final Set<String> CLASSES = Set.of("1.2.840.10008.5.1.4.1.1.1", "1.2.840.10008.5.1.4.1.1.1.1",
            "1.2.840.10008.5.1.4.1.1.1.1.1", "1.2.840.10008.5.1.4.1.1.1.2", "1.2.840.10008.5.1.4.1.1.1.2.1",
            "1.2.840.10008.5.1.4.1.1.2", "1.2.840.10008.5.1.4.1.1.4", "1.2.840.10008.5.1.4.1.1.7");

    /** Unités définies par PS3.3 C.11.1.1.2 ; toute autre valeur, un texte libre, devient « US », non précisée. */
    private static final Set<String> UNITS = Set.of("HU", "OD", "US", "MGML", "Z_EFF", "ED", "EDW", "HU_MOD", "PCT");

    private static final Map<Integer, Rule> RULES = Map.ofEntries(
            Map.entry(Tag.SOPClassUID, code(VR.UI, CLASSES)),
            Map.entry(Tag.Modality, code(VR.CS, DicomReader.ACCEPTED_MODALITIES)),
            Map.entry(Tag.SamplesPerPixel, integer(1, 1)),
            Map.entry(Tag.PhotometricInterpretation, code(VR.CS, Set.of("MONOCHROME1", "MONOCHROME2"))),
            Map.entry(Tag.Rows, integer(1, 0xFFFF)),
            Map.entry(Tag.Columns, integer(1, 0xFFFF)),
            Map.entry(Tag.BitsAllocated, integer(8, 16)),
            Map.entry(Tag.BitsStored, integer(1, 16)),
            Map.entry(Tag.HighBit, integer(0, 15)),
            Map.entry(Tag.PixelRepresentation, integer(0, 1)),
            Map.entry(Tag.PixelPaddingValue, integer(Short.MIN_VALUE, 0xFFFF)),
            Map.entry(Tag.PixelPaddingRangeLimit, integer(Short.MIN_VALUE, 0xFFFF)),
            Map.entry(Tag.PixelSpacing, decimal(2, 2, 1e-6, 100)),
            Map.entry(Tag.ImagerPixelSpacing, decimal(2, 2, 1e-6, 100)),
            Map.entry(Tag.PixelAspectRatio, new Rule(VR.IS, v -> v.length == 2 && numbers(v, 1, 0xFFFF)
                    && Arrays.stream(v).allMatch(s -> s.matches("[0-9]+")))),
            Map.entry(Tag.RescaleIntercept, decimal(1, 1, -1e5, 1e5)),
            Map.entry(Tag.RescaleSlope, decimal(1, 1, -1e5, 1e5)),
            Map.entry(Tag.RescaleType, code(VR.LO, UNITS)),
            Map.entry(Tag.WindowCenter, decimal(1, 8, -1e5, 1e5)),
            Map.entry(Tag.WindowWidth, decimal(1, 8, 0, 1e5)),
            Map.entry(Tag.VOILUTFunction, code(VR.CS, Set.of("LINEAR", "LINEAR_EXACT", "SIGMOID"))),
            Map.entry(Tag.PresentationLUTShape, code(VR.CS, Set.of("IDENTITY", "INVERSE"))),
            Map.entry(Tag.LossyImageCompression, code(VR.CS, Set.of("00", "01"))));

    /** Exigés présents par la norme (type 2), écrits sans valeur. */
    private static final Map<Integer, VR> EMPTIED = Map.of(Tag.PatientName, VR.PN, Tag.PatientID, VR.LO,
            Tag.PatientBirthDate, VR.DA, Tag.PatientSex, VR.CS, Tag.StudyDate, VR.DA, Tag.StudyTime, VR.TM,
            Tag.StudyID, VR.SH, Tag.AccessionNumber, VR.SH, Tag.ReferringPhysicianName, VR.PN);

    private static final Set<Integer> PSEUDONYMS = Set.of(Tag.StudyInstanceUID, Tag.SeriesInstanceUID,
            Tag.FrameOfReferenceUID);

    /** Écrits par l'export, valeurs fixes. L'image marquée est une image dérivée. */
    private static final Map<Integer, Rule> CONSTANTS = Map.of(
            Tag.ImageType, new Rule(VR.CS, v -> Arrays.equals(v, new String[] {"DERIVED", "SECONDARY"})),
            Tag.PatientIdentityRemoved, code(VR.CS, Set.of("YES")),
            Tag.DeidentificationMethod, code(VR.LO, Set.of(VERSION)),
            Tag.LongitudinalTemporalInformationModified, code(VR.CS, Set.of("REMOVED")));

    /** Pixels déclarés identifiants (texte incrusté, visage reconnaissable) : seule la valeur « NO » permet l'export. */
    private static final int[] IDENTIFYING_PIXELS = {Tag.BurnedInAnnotation, Tag.RecognizableVisualFeatures};

    /** 16 octets en décimal : la forme écrite par {@link DicomWriter#uid}. */
    private static final Pattern NEW_UID = Pattern.compile("2\\.25\\.(0|[1-9][0-9]{0,38})");

    private ResearchHeader() {
    }

    /**
     * En-tête neuf, contrôlé.
     *
     * @param source     jeu de données d'origine
     * @param pseudonyms 16 octets stables pour un UID d'origine, sans lien calculable avec lui
     * @throws ResidualIdentifierException valeur inattendue, table de correspondance, ou pixels déclarés identifiants
     */
    static Attributes clean(Attributes source, Function<String, byte[]> pseudonyms) {
        require(!source.containsValue(Tag.ModalityLUTSequence));
        for (int tag : IDENTIFYING_PIXELS) {
            require(!source.containsValue(tag) || "NO".equals(source.getString(tag)));
        }
        Attributes out = new Attributes(source.bigEndian());
        RULES.forEach((tag, rule) -> {
            if (!source.containsValue(tag)) {
                return;
            }
            String[] values = values(source, tag);
            if (tag == Tag.RescaleType && !rule.values().test(values)) {
                values = new String[] {"US"};
            }
            require(rule.values().test(values));
            if (rule.vr() == VR.US) {
                int value = Integer.parseInt(values[0]);
                out.setInt(tag, value < 0 || source.getVR(tag) == VR.SS ? VR.SS : VR.US, value);
            } else {
                out.setString(tag, rule.vr(), values);
            }
        });
        EMPTIED.forEach(out::setNull);
        for (int tag : PSEUDONYMS) {
            String uid = source.getString(tag);
            if (uid != null) {
                out.setString(tag, VR.UI, DicomWriter.uid(pseudonyms.apply(uid)));
            }
        }
        out.setString(Tag.ImageType, VR.CS, "DERIVED", "SECONDARY");
        out.setString(Tag.PatientIdentityRemoved, VR.CS, "YES");
        out.setString(Tag.DeidentificationMethod, VR.LO, VERSION);
        out.setString(Tag.LongitudinalTemporalInformationModified, VR.CS, "REMOVED");
        return out;
    }

    /**
     * Contrôle d'une copie relue.
     *
     * @throws ResidualIdentifierException attribut hors de la liste, valeur inattendue ou attribut d'identité non vide
     */
    public static void requireClean(DicomImage copy) {
        check(copy.dataset());
    }

    static void check(Attributes ds) {
        Map<Integer, Rule> allowed = new HashMap<>(RULES);
        allowed.putAll(CONSTANTS);
        PSEUDONYMS.forEach(tag -> allowed.put(tag, newUid()));
        allowed.put(Tag.SOPInstanceUID, newUid());
        for (int tag : ds.tags()) {
            if (EMPTIED.containsKey(tag)) {
                require(!ds.containsValue(tag));
            } else {
                Rule rule = allowed.get(tag);
                require(rule != null && ds.getVR(tag) != VR.SQ && ds.containsValue(tag)
                        && rule.values().test(values(ds, tag)));
            }
        }
        CONSTANTS.keySet().forEach(tag -> require(ds.containsValue(tag)));
    }

    private static Rule newUid() {
        return new Rule(VR.UI, v -> v.length == 1 && NEW_UID.matcher(v[0]).matches());
    }

    private static Rule code(VR vr, Set<String> permitted) {
        return new Rule(vr, v -> v.length == 1 && permitted.contains(v[0]));
    }

    /** Entier binaire sur 16 bits, écrit {@code US} ou {@code SS}. */
    private static Rule integer(int min, int max) {
        return new Rule(VR.US, v -> v.length == 1 && v[0].matches("-?[0-9]{1,5}") && numbers(v, min, max));
    }

    private static Rule decimal(int least, int most, double min, double max) {
        return new Rule(VR.DS, v -> v.length >= least && v.length <= most && numbers(v, min, max));
    }

    private static boolean numbers(String[] values, double min, double max) {
        for (String s : values) {
            if (s == null || s.length() > 16 || !DECIMAL.matcher(s).matches()) {
                return false;
            }
            double value = Double.parseDouble(s);
            if (value < min || value > max) {
                return false;
            }
        }
        return true;
    }

    /** Valeurs en texte ; tableau vide pour une séquence ou une valeur illisible. */
    private static String[] values(Attributes ds, int tag) {
        if (ds.getVR(tag) == VR.SQ) {
            return new String[0];
        }
        String[] values = ds.getStrings(tag);
        return values == null ? new String[0] : values;
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw new ResidualIdentifierException();
        }
    }
}
