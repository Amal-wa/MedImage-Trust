package tn.medimagetrust.dicom;

import tn.medimagetrust.embedding.PixelImage;

/** Pont de test : fichiers DICOM synthétiques pour les autres packages (chaîne d'émission, import par l'API). */
public final class DicomPipelineSupport {
    private DicomPipelineSupport() {}

    /** Fichier CT valide (Explicit VR Little Endian, 16 bits alloués, non signé) portant les pixels de {@code image}. */
    public static byte[] fichier(PixelImage image) {
        return DicomFixture.of(image, 16, 0).bytes();
    }

    /** Même fichier, avec des valeurs reconnaissables dans les attributs texte (nom, description). */
    public static byte[] fichierNomme(PixelImage image, String patient, String description) {
        return DicomFixture.of(image, 16, 0).str(0x00100010, "PN", patient).str(0x00081030, "LO", description).bytes();
    }

    /** Valeur texte d'un attribut de premier niveau, ou {@code null}. */
    public static String texte(byte[] file, int tag) {
        try (var in = new org.dcm4che3.io.DicomInputStream(new java.io.ByteArrayInputStream(file))) {
            return in.readDatasetUntilPixelData().getString(tag);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /**
     * Même fichier, réécrit sous un autre {@code SOPInstanceUID} (jeu de données et méta-informations) : longueurs recalculées,
     * donc fichier bien formé quelle que soit la longueur de l'UID ; pixels inchangés.
     */
    public static byte[] sousIdentifiant(byte[] file, String uid) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(file.length + 64);
        try (var in = new org.dcm4che3.io.DicomInputStream(new java.io.ByteArrayInputStream(file))) {
            var fmi = in.getFileMetaInformation();
            var ds = in.readDataset();
            fmi.setString(org.dcm4che3.data.Tag.MediaStorageSOPInstanceUID, org.dcm4che3.data.VR.UI, uid);
            ds.setString(org.dcm4che3.data.Tag.SOPInstanceUID, org.dcm4che3.data.VR.UI, uid);
            try (var dos = new org.dcm4che3.io.DicomOutputStream(out, org.dcm4che3.data.UID.ExplicitVRLittleEndian)) {
                dos.writeDataset(fmi, ds);
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    /**
     * La même copie telle que l'écrivait la version précédente : ni description de la dérivation, ni référence à la source, et
     * le type d'image de l'original. Pixels et tout le reste inchangés.
     */
    public static byte[] formatPrecedent(byte[] copy, byte[] original) {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream(copy.length);
        try (var in = new org.dcm4che3.io.DicomInputStream(new java.io.ByteArrayInputStream(copy));
             var before = new org.dcm4che3.io.DicomInputStream(new java.io.ByteArrayInputStream(original))) {
            var fmi = in.getFileMetaInformation();
            var ds = in.readDataset();
            var source = before.readDatasetUntilPixelData();
            for (int tag : new int[] {org.dcm4che3.data.Tag.ImageType, org.dcm4che3.data.Tag.DerivationDescription,
                    org.dcm4che3.data.Tag.SourceImageSequence}) {
                ds.remove(tag);
                if (source.contains(tag)) {
                    ds.setValue(tag, source.getVR(tag), source.getValue(tag));
                }
            }
            try (var dos = new org.dcm4che3.io.DicomOutputStream(out, org.dcm4che3.data.UID.ExplicitVRLittleEndian)) {
                dos.writeDataset(fmi, ds);
            }
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    /** Annotation incrustée déclarée ({@code BurnedInAnnotation = YES}). */
    public static byte[] annotationIncrustee(PixelImage image) {
        return DicomFixture.of(image, 16, 0).str(0x00280301, "CS", "YES").bytes();
    }

    /** Overlay présent (groupe 6000). */
    public static byte[] overlay(PixelImage image) {
        return DicomFixture.of(image, 16, 0).us(0x60000010, 8).bytes();
    }

    /** Préambule d'exécutable (fichier polyglotte). */
    public static byte[] preambuleExecutable(PixelImage image) {
        DicomFixture f = DicomFixture.of(image, 16, 0);
        f.preamble[0] = 'M';
        f.preamble[1] = 'Z';
        return f.bytes();
    }
}
