package tn.medimagetrust.dicom;

import org.dcm4che3.data.Attributes;
import org.dcm4che3.data.Sequence;
import org.dcm4che3.data.Tag;
import org.dcm4che3.data.VR;

import java.util.HashSet;
import java.util.Set;
import java.util.function.Function;

/**
 * Nettoyage de l'en-tête d'un export de recherche (SEC-D06), liste versionnée {@value #VERSION}.
 *
 * <p>La liste est inspirée de l'annexe E de DICOM PS3.15, sans en revendiquer la conformité. Elle est écrite à l'envers :
 * au lieu d'énumérer ce qui identifie une personne, elle énumère ce qui est gardé. Un attribut absent de la liste, connu
 * ou non, est retiré.</p>
 * <ul>
 *   <li>Gardés : attributs d'interprétation des pixels (SEC-M03) et paramètres techniques d'acquisition, tous numériques
 *       ou codés. Aucun texte libre, aucune date, aucun nom de personne, de lieu ou d'appareil.</li>
 *   <li>Vidés : attributs d'identité que la norme exige présents.</li>
 *   <li>Remplacés : UID d'étude, de série et de repère, par un pseudonyme constant pour un même protocole ; l'UID de
 *       l'instance est tiré au hasard par {@link DicomWriter}.</li>
 * </ul>
 * <p>{@link #check} relit le résultat avec la même liste : un attribut en trop, ou un attribut d'identité non vide, bloque
 * l'export.</p>
 */
public final class ResearchHeader {

    /** Version de la liste, écrite dans {@code DeidentificationMethod (0012,0063)}. */
    public static final String VERSION = "MIT-RECH-v1";

    /** Identifiant restant après le nettoyage : l'export est annulé. Message fixe, sans nom ni valeur d'attribut. */
    public static final class ResidualIdentifierException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        ResidualIdentifierException() {
            super("Identifiant résiduel dans l'en-tête", null, false, false);
        }
    }

    private static final Set<Integer> KEPT = Set.of(
            // Objet et acquisition
            Tag.SOPClassUID, Tag.ImageType, Tag.Modality, Tag.ConversionType, Tag.PresentationIntentType,
            Tag.BodyPartExamined, Tag.ViewPosition, Tag.Laterality, Tag.ImageLaterality, Tag.PatientPosition,
            Tag.PatientOrientation, Tag.KVP, Tag.ExposureTime, Tag.XRayTubeCurrent, Tag.Exposure, Tag.ExposureInuAs,
            Tag.SliceThickness, Tag.SpacingBetweenSlices, Tag.ScanningSequence, Tag.SequenceVariant, Tag.ScanOptions,
            Tag.MRAcquisitionType, Tag.RepetitionTime, Tag.EchoTime, Tag.InversionTime, Tag.FlipAngle,
            Tag.MagneticFieldStrength, Tag.BodyPartThickness, Tag.CompressionForce, Tag.GantryDetectorTilt,
            // Position dans la série
            Tag.SeriesNumber, Tag.AcquisitionNumber, Tag.InstanceNumber, Tag.ImagePositionPatient,
            Tag.ImageOrientationPatient, Tag.SliceLocation,
            // Pixels et leur interprétation (SEC-M03)
            Tag.SamplesPerPixel, Tag.PhotometricInterpretation, Tag.Rows, Tag.Columns, Tag.NumberOfFrames,
            Tag.PixelSpacing, Tag.ImagerPixelSpacing, Tag.PixelAspectRatio, Tag.BitsAllocated, Tag.BitsStored, Tag.HighBit,
            Tag.PixelRepresentation, Tag.PixelPaddingValue, Tag.PixelPaddingRangeLimit, Tag.PixelIntensityRelationship,
            Tag.PixelIntensityRelationshipSign, Tag.RescaleIntercept, Tag.RescaleSlope, Tag.RescaleType,
            Tag.WindowCenter, Tag.WindowWidth, Tag.VOILUTFunction, Tag.PresentationLUTShape, Tag.ModalityLUTSequence,
            Tag.VOILUTSequence, Tag.LossyImageCompression, Tag.LossyImageCompressionRatio);

    /** Dans {@code ModalityLUTSequence} et {@code VOILUTSequence}. */
    private static final Set<Integer> KEPT_IN_LUT = Set.of(Tag.LUTDescriptor, Tag.LUTData, Tag.ModalityLUTType);

    /** Exigés par la norme (type 2), écrits sans valeur. */
    private static final Set<Integer> EMPTIED = Set.of(Tag.PatientName, Tag.PatientID, Tag.PatientBirthDate,
            Tag.PatientSex, Tag.StudyDate, Tag.StudyTime, Tag.StudyID, Tag.AccessionNumber, Tag.ReferringPhysicianName);

    private static final Set<Integer> PSEUDONYMS = Set.of(Tag.StudyInstanceUID, Tag.SeriesInstanceUID,
            Tag.FrameOfReferenceUID);

    /** Unités définies par PS3.3 C.11.1.1.2 ; toute autre valeur, un texte libre, devient « US », non précisée. */
    private static final Set<String> UNITS = Set.of("HU", "OD", "US", "MGML", "Z_EFF", "ED", "EDW", "HU_MOD", "PCT");

    private ResearchHeader() {
    }

    /**
     * En-tête nettoyé et contrôlé.
     *
     * @param source     copie déjà filtrée par {@link DicomWriter#sanitizedCopy}
     * @param pseudonyms 16 octets stables pour un UID d'origine, sans lien calculable avec lui
     */
    static Attributes clean(Attributes source, Function<String, byte[]> pseudonyms) {
        Attributes out = new Attributes(source.bigEndian());
        for (int tag : KEPT) {
            VR vr = source.getVR(tag);
            if (vr == null) {
                continue;
            }
            if (vr == VR.SQ) {
                tables(source, tag, out);
            } else {
                out.setValue(tag, vr, source.getValue(tag));
            }
        }
        unit(out, Tag.RescaleType);
        String[] type = out.getStrings(Tag.ImageType);
        if (type != null && type.length > 3) {
            out.setString(Tag.ImageType, VR.CS, type[0], type[1], type[2]); // la suite est propre au fabricant
        }
        EMPTIED.forEach(tag -> out.setNull(tag, vr(tag)));
        for (int tag : PSEUDONYMS) {
            String uid = source.getString(tag);
            if (uid != null) {
                out.setString(tag, VR.UI, DicomWriter.uid(pseudonyms.apply(uid)));
            }
        }
        out.setString(Tag.PatientIdentityRemoved, VR.CS, "YES");
        out.setString(Tag.DeidentificationMethod, VR.LO, VERSION);
        out.setString(Tag.LongitudinalTemporalInformationModified, VR.CS, "REMOVED");
        return out;
    }

    private static void tables(Attributes source, int tag, Attributes out) {
        Sequence items = source.getSequence(tag);
        if (items == null || items.isEmpty()) {
            return;
        }
        Sequence copies = out.newSequence(tag, items.size());
        for (Attributes item : items) {
            Attributes copy = new Attributes(item.bigEndian());
            for (int inner : KEPT_IN_LUT) {
                if (item.getVR(inner) != null) {
                    copy.setValue(inner, item.getVR(inner), item.getValue(inner));
                }
            }
            unit(copy, Tag.ModalityLUTType);
            copies.add(copy);
        }
    }

    private static void unit(Attributes ds, int tag) {
        String value = ds.getString(tag);
        if (value != null && !UNITS.contains(value)) {
            ds.setString(tag, VR.LO, "US");
        }
    }

    private static VR vr(int tag) {
        return switch (tag) {
            case Tag.PatientName, Tag.ReferringPhysicianName -> VR.PN;
            case Tag.PatientID -> VR.LO;
            case Tag.PatientBirthDate, Tag.StudyDate -> VR.DA;
            case Tag.StudyTime -> VR.TM;
            case Tag.PatientSex -> VR.CS;
            default -> VR.SH;
        };
    }

    /**
     * Contrôle d'une copie relue.
     *
     * @throws ResidualIdentifierException attribut hors de la liste, ou attribut d'identité non vide
     */
    public static void requireClean(DicomImage copy) {
        check(copy.dataset());
    }

    static void check(Attributes ds) {
        Set<Integer> allowed = new HashSet<>(KEPT);
        allowed.addAll(EMPTIED);
        allowed.addAll(PSEUDONYMS);
        allowed.addAll(Set.of(Tag.SOPInstanceUID, Tag.PatientIdentityRemoved, Tag.DeidentificationMethod,
                Tag.LongitudinalTemporalInformationModified));
        only(ds, allowed);
        for (int tag : EMPTIED) {
            require(!ds.containsValue(tag));
        }
        for (int tag : PSEUDONYMS) {
            require(!ds.containsValue(tag) || ds.getString(tag).startsWith(DicomWriter.UUID_ROOT));
        }
        require("YES".equals(ds.getString(Tag.PatientIdentityRemoved))
                && VERSION.equals(ds.getString(Tag.DeidentificationMethod)));
        unitOnly(ds, Tag.RescaleType);
        for (int tag : new int[] {Tag.ModalityLUTSequence, Tag.VOILUTSequence}) {
            Sequence items = ds.getSequence(tag);
            if (items != null) {
                for (Attributes item : items) {
                    only(item, KEPT_IN_LUT);
                    unitOnly(item, Tag.ModalityLUTType);
                }
            }
        }
    }

    private static void only(Attributes ds, Set<Integer> allowed) {
        for (int tag : ds.tags()) {
            require(allowed.contains(tag));
        }
    }

    private static void unitOnly(Attributes ds, int tag) {
        require(!ds.containsValue(tag) || UNITS.contains(ds.getString(tag)));
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw new ResidualIdentifierException();
        }
    }
}
