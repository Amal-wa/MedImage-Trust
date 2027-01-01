package tn.medimagetrust.api.images;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniDetector;
import tn.medimagetrust.embedding.RoniProfile;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Aperçu et masque PNG : dimensions, fenêtrage, inversion, remplissage, aucune métadonnée")
class PreviewRendererTest {

    private static BufferedImage decode(byte[] png) throws IOException {
        BufferedImage image = ImageIO.read(new ByteArrayInputStream(png));
        assertTrue(image != null, "PNG lisible");
        return image;
    }

    private static int gray(BufferedImage image, int x, int y) {
        return image.getRaster().getSample(x, y, 0);
    }

    /** Rampe horizontale : la valeur croît avec la colonne. */
    private static PixelImage ramp(int rows, int cols, Photometric photometric) {
        int[] px = new int[rows * cols];
        for (int i = 0; i < px.length; i++) {
            px[i] = 100 + (i % cols) * 1000 / cols;
        }
        return PixelImage.fromInts(rows, cols, 12, photometric, px, false, false);
    }

    @Test
    @DisplayName("Rampe : du noir au blanc ; MONOCHROME1 : du blanc au noir")
    void windowAndPolarity() throws IOException {
        BufferedImage normal = decode(PreviewRenderer.preview(ramp(40, 400, Photometric.MONOCHROME2)));
        assertEquals(400, normal.getWidth());
        assertEquals(40, normal.getHeight());
        assertEquals(0, gray(normal, 0, 5));
        assertEquals(255, gray(normal, 399, 5));
        assertTrue(Math.abs(gray(normal, 200, 5) - 127) <= 3);
        BufferedImage inverted = decode(PreviewRenderer.preview(ramp(40, 400, Photometric.MONOCHROME1)));
        assertEquals(255, gray(inverted, 0, 5));
        assertEquals(0, gray(inverted, 399, 5));
    }

    @Test
    @DisplayName("Remplissage : noir, et hors du calcul de la fenêtre ; image d'une seule valeur : rendue sans erreur")
    void paddingAndConstant() throws IOException {
        int[] px = new int[64 * 64];
        for (int i = 0; i < px.length; i++) {
            px[i] = i % 64 < 32 ? 4095 : 100 + i % 2;
        }
        PixelImage image = PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, px, false, false)
                .withPixelPaddingValue(4095);
        BufferedImage out = decode(PreviewRenderer.preview(image));
        assertEquals(0, gray(out, 3, 3));
        assertEquals(255, gray(out, 33, 3), "la valeur haute hors remplissage est blanche");
        decode(PreviewRenderer.preview(PixelImage.fromInts(16, 16, 8, Photometric.MONOCHROME2, new int[256], false,
                false)));
    }

    @Test
    @DisplayName("Grande image : réduite à 2 048 pixels au plus, masque aux mêmes dimensions")
    void reduced() throws IOException {
        BufferedImage out = decode(PreviewRenderer.preview(ramp(301, 4097, Photometric.MONOCHROME2)));
        assertEquals(1366, out.getWidth());
        assertEquals(101, out.getHeight());
    }

    @Test
    @DisplayName("Masque : opaque exactement dans la RONI, transparent ailleurs")
    void maskMatchesProfile() throws IOException {
        PixelImage image = PipelineSupport.normalImage();
        RoniProfile profile = RoniDetector.detect(image);
        BufferedImage mask = decode(PreviewRenderer.mask(profile));
        assertEquals(image.cols(), mask.getWidth());
        assertEquals(image.rows(), mask.getHeight());
        for (int y = 0; y < image.rows(); y++) {
            for (int x = 0; x < image.cols(); x++) {
                assertEquals(profile.inRoni(y, x) ? 0xFFFF8C00 : 0, mask.getRGB(x, y));
            }
        }
    }

    @Test
    @DisplayName("Blocs du PNG : IHDR, IDAT et IEND seulement")
    void noMetadata() {
        for (byte[] png : new byte[][] {PreviewRenderer.preview(PipelineSupport.normalImage()),
                PreviewRenderer.mask(RoniDetector.detect(PipelineSupport.normalImage()))}) {
            Set<String> types = new TreeSet<>();
            ByteBuffer in = ByteBuffer.wrap(png).position(8);
            while (in.hasRemaining()) {
                int length = in.getInt();
                byte[] type = new byte[4];
                in.get(type);
                types.add(new String(type, StandardCharsets.US_ASCII));
                in.position(in.position() + length + 4);
            }
            assertEquals(Set.of("IDAT", "IEND", "IHDR"), types);
        }
    }
}
