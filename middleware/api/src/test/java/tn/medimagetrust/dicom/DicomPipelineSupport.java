package tn.medimagetrust.dicom;

import tn.medimagetrust.embedding.PixelImage;

/** Pont de test : fichier DICOM d'un fantôme (utilisé par {@code tn.medimagetrust.pipeline.EmissionPipelineTest}). */
public final class DicomPipelineSupport {
    private DicomPipelineSupport() {}

    /** Fichier CT valide (Explicit VR Little Endian, 16 bits alloués, non signé) portant les pixels de {@code image}. */
    public static byte[] fichier(PixelImage image) {
        return DicomFixture.of(image, 16, 0).bytes();
    }
}
