package tn.medimagetrust.common.token;

/**
 * Seule exception levée par la vérification d'un jeton, quelle que soit la cause (format, en-tête, clé inconnue,
 * signature, revendication, révocation, erreur interne).
 *
 * <p>Le message est toujours le même et l'exception ne porte ni cause ni trace de pile : un attaquant ne peut pas
 * distinguer les cas d'échec, ni par le message, ni par le type, ni par la trace.</p>
 */
public final class InvalidTokenException extends RuntimeException {

    /** Message unique, quelle que soit la cause. */
    public static final String MESSAGE = "Jeton invalide";

    private static final long serialVersionUID = 1L;

    public InvalidTokenException() {
        super(MESSAGE, null, false, false);
    }
}
