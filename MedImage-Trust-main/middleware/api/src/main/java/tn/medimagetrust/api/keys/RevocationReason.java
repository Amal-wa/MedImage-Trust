package tn.medimagetrust.api.keys;

import java.util.Arrays;
import java.util.Optional;

/** Motifs de révocation : liste fermée, la même que le {@code CHECK} de {@code signing_key}. */
public enum RevocationReason {
    COMPROMISE("compromission"),
    LOSS_OF_CONTROL("perte_de_controle"),
    REGISTRATION_ERROR("erreur_enregistrement"),
    OTHER("autre");

    private final String code;

    RevocationReason(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static Optional<RevocationReason> of(String code) {
        return Arrays.stream(values()).filter(r -> r.code.equals(code)).findFirst();
    }
}
