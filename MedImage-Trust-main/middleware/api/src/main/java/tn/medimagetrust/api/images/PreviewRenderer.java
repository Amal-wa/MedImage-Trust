package tn.medimagetrust.api.images;

import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniProfile;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.zip.CRC32;
import java.util.zip.Deflater;

/**
 * Aperçu PNG 8 bits d'une image et masque de sa RONI, non diagnostiques.
 *
 * <ul>
 *   <li>Fenêtrage : valeurs de rang 0,5 % et 99,5 %, remplissage exclu ; MONOCHROME1 est inversé. Les attributs de
 *       fenêtre du fichier, non fiables, ne sont pas lus.</li>
 *   <li>Réduction par un entier : le plus grand côté fait {@value #MAX_SIDE} pixels au plus. L'aperçu est la moyenne de
 *       chaque carré ; le masque colore un pixel dès qu'un pixel du carré est dans la RONI (rien n'est caché).</li>
 *   <li>PNG écrit ici : en-tête, pixels, fin. Aucune métadonnée, aucun texte.</li>
 * </ul>
 */
public final class PreviewRenderer {

    /** Plus grand côté de l'aperçu, en pixels. */
    static final int MAX_SIDE = 2048;

    private static final byte[] SIGNATURE = {(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    private static final byte GRAY = 0;
    private static final byte RGBA = 6;
    /** Couleur du masque : orange opaque ; la PWA règle la transparence. */
    private static final byte[] MASK_COLOR = {(byte) 0xFF, (byte) 0x8C, 0, (byte) 0xFF};

    private PreviewRenderer() {
    }

    /** Aperçu en niveaux de gris. */
    public static byte[] preview(PixelImage image) {
        int factor = factor(image.rows(), image.cols());
        int[] window = window(image);
        int low = window[0];
        int range = window[1] - low;
        boolean inverted = image.photometric() == Photometric.MONOCHROME1;
        int width = reduced(image.cols(), factor);
        return png(reduced(image.rows(), factor), width, GRAY, 1, (row, line) -> {
            int lastRow = Math.min(image.rows(), (row + 1) * factor);
            for (int c = 0; c < width; c++) {
                int lastCol = Math.min(image.cols(), (c + 1) * factor);
                long sum = 0;
                int count = 0;
                for (int y = row * factor; y < lastRow; y++) {
                    for (int x = c * factor; x < lastCol; x++) {
                        int v = padded(image, image.pixel(y, x)) ? 0
                                : Math.clamp((image.pixel(y, x) - low) * 255L / range, 0, 255);
                        sum += inverted && !padded(image, image.pixel(y, x)) ? 255 - v : v;
                        count++;
                    }
                }
                line[1 + c] = (byte) (sum / count);
            }
        });
    }

    /** Masque de la RONI, aux dimensions de l'aperçu : orange dans la RONI, transparent ailleurs. */
    static byte[] mask(RoniProfile profile) {
        int factor = factor(profile.rows(), profile.cols());
        int width = reduced(profile.cols(), factor);
        return png(reduced(profile.rows(), factor), width, RGBA, 4, (row, line) -> {
            for (int c = 0; c < width; c++) {
                if (touchesRoni(profile, row * factor, c * factor, factor)) {
                    System.arraycopy(MASK_COLOR, 0, line, 1 + 4 * c, 4);
                } else {
                    java.util.Arrays.fill(line, 1 + 4 * c, 5 + 4 * c, (byte) 0);
                }
            }
        });
    }

    private static boolean touchesRoni(RoniProfile profile, int top, int left, int factor) {
        // Une RONI est faite de blocs entiers de 8 × 8 : les coins du carré suffisent (réduction inférieure à 8).
        int bottom = Math.min(profile.rows(), top + factor) - 1;
        int right = Math.min(profile.cols(), left + factor) - 1;
        return profile.inRoni(top, left) || profile.inRoni(top, right)
                || profile.inRoni(bottom, left) || profile.inRoni(bottom, right);
    }

    private static int factor(int rows, int cols) {
        int factor = Math.ceilDiv(Math.max(rows, cols), MAX_SIDE);
        if (factor > EmbeddingProfile.BLOCK) {
            throw new IllegalArgumentException("Dimensions hors limites");
        }
        return factor;
    }

    private static int reduced(int side, int factor) {
        return Math.ceilDiv(side, factor);
    }

    /** Valeurs basse et haute de la fenêtre ; toujours {@code haute > basse}. */
    private static int[] window(PixelImage image) {
        int[] histogram = new int[1 << 16];
        long total = 0;
        for (int i = 0; i < image.pixelCount(); i++) {
            int v = image.pixel(i);
            if (!padded(image, v)) {
                histogram[v]++;
                total++;
            }
        }
        long skip = total / 200;
        int low = 0;
        for (long seen = 0; low < histogram.length - 1 && (seen += histogram[low]) <= skip; ) {
            low++;
        }
        int high = histogram.length - 1;
        for (long seen = 0; high > 0 && (seen += histogram[high]) <= skip; ) {
            high--;
        }
        return new int[] {low, Math.max(high, low + 1)};
    }

    private static boolean padded(PixelImage image, int value) {
        if (image.pixelPaddingValue().isEmpty()) {
            return false;
        }
        int a = image.pixelPaddingValue().getAsInt();
        int b = image.pixelPaddingRangeLimit().orElse(a);
        return value >= Math.min(a, b) && value <= Math.max(a, b);
    }

    /** Remplit une ligne ; {@code line[0]} est le filtre PNG, laissé à 0. */
    @FunctionalInterface
    private interface LineWriter {
        void write(int row, byte[] line);
    }

    private static byte[] png(int height, int width, byte colorType, int channels, LineWriter lines) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(64 * 1024);
        Deflater deflater = new Deflater(Deflater.BEST_SPEED);
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.write(SIGNATURE);
            ByteArrayOutputStream header = new ByteArrayOutputStream(13);
            try (DataOutputStream h = new DataOutputStream(header)) {
                h.writeInt(width);
                h.writeInt(height);
                h.write(new byte[] {8, colorType, 0, 0, 0});
            }
            chunk(out, "IHDR", header.toByteArray(), 13);
            byte[] line = new byte[Math.addExact(1, Math.multiplyExact(width, channels))];
            byte[] buffer = new byte[64 * 1024];
            for (int row = 0; row < height; row++) {
                lines.write(row, line);
                deflater.setInput(line);
                drain(deflater, buffer, out);
            }
            deflater.finish();
            drain(deflater, buffer, out);
            chunk(out, "IEND", new byte[0], 0);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            deflater.end();
        }
        return bytes.toByteArray();
    }

    private static void drain(Deflater deflater, byte[] buffer, DataOutputStream out) throws IOException {
        int n;
        while ((n = deflater.deflate(buffer)) > 0) {
            chunk(out, "IDAT", buffer, n);
        }
    }

    private static void chunk(DataOutputStream out, String type, byte[] data, int length) throws IOException {
        byte[] name = type.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        CRC32 crc = new CRC32();
        crc.update(name);
        crc.update(data, 0, length);
        out.writeInt(length);
        out.write(name);
        out.write(data, 0, length);
        out.writeInt((int) crc.getValue());
    }
}
