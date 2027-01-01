package tn.medimagetrust.api.keys;

import tn.medimagetrust.crypto.AesGcm;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.Ed25519;
import tn.medimagetrust.crypto.KeyProvider;

import javax.crypto.SecretKey;

/**
 * KEK tirée à l'instant et ses deux clés publiques Ed25519, à enregistrer au registre.
 *
 * @param signature clé publique de signature de W
 * @param anchor    clé publique d'ancrage du journal
 */
public record NewKek(int kid, SecretKey kek, byte[] signature, byte[] anchor) {

    /** Tire une KEK de 256 bits pour ce kid. */
    public static NewKek generate(int kid) {
        SecretKey kek = AesGcm.generateKey();
        CryptoService crypto = crypto(kid, kek);
        return new NewKek(kid, kek, Ed25519.rawPublicKey(crypto.publicKey(kid)),
                Ed25519.rawPublicKey(crypto.logKeyPair(kid).getPublic()));
    }

    /** Service crypto qui ne connaît que cette KEK. */
    public static CryptoService crypto(int kid, SecretKey kek) {
        return new CryptoService(new KeyProvider() {
            @Override
            public int activeKid() {
                return kid;
            }

            @Override
            public SecretKey kek(int asked) {
                if (asked != kid) {
                    throw new IllegalArgumentException("kid inconnu");
                }
                return kek;
            }
        });
    }

    /** N'imprime aucun octet de clé. */
    @Override
    public String toString() {
        return "NewKek[contenu masqué]";
    }
}
