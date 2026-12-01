package tn.medimagetrust.common.token;

import java.io.ByteArrayOutputStream;

/**
 * Pre-Authentication Encoding de PASETO (spécification PASETO, « Common », PAE) :
 *
 * <pre>
 * PAE(p0, …, pn-1) = LE64(n) ‖ LE64(len(p0)) ‖ p0 ‖ … ‖ LE64(len(pn-1)) ‖ pn-1
 * LE64(x)          = x sur 64 bits, petit-boutiste, bit de poids fort forcé à 0
 * </pre>
 *
 * Chaque morceau est préfixé par sa longueur : aucun découpage différent des mêmes octets ne donne la même entrée
 * de signature.
 */
public final class Pae {

    private Pae() {
    }

    /** Encode les morceaux dans l'ordre. */
    public static byte[] encode(byte[]... pieces) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(le64(pieces.length));
        for (byte[] piece : pieces) {
            out.writeBytes(le64(piece.length));
            out.writeBytes(piece);
        }
        return out.toByteArray();
    }

    /** Entier sur 64 bits petit-boutiste, bit de poids fort à 0 (compatibilité avec les langages sans entier non signé). */
    static byte[] le64(long value) {
        byte[] out = new byte[8];
        long n = value;
        for (int i = 0; i < 8; i++) {
            if (i == 7) {
                n &= 127;
            }
            out[i] = (byte) (n & 0xFF);
            n >>>= 8;
        }
        return out;
    }
}
