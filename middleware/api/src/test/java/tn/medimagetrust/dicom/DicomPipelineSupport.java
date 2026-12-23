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
