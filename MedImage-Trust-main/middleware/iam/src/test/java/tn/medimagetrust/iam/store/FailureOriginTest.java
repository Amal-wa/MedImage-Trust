package tn.medimagetrust.iam.store;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Origine technique d'une erreur : types, endroit, code SQL ; jamais les messages. */
@Tag("SEC07")
@DisplayName("Journal : origine technique d'une erreur, sans aucun message")
class FailureOriginTest {

    @Test
    @DisplayName("Chaîne des causes : types et code SQL, aucun message ; boucle de causes bornée")
    void typesOnly() {
        String secret = "valeur-saisie";
        String origin = FailureOrigin.of(new IllegalStateException(secret,
                new SQLException("Key (login)=(" + secret + ") already exists", "23505")));
        assertTrue(origin.matches("IllegalStateException@FailureOriginTest:\\d+ <- SQLException\\[23505]@FailureOriginTest:\\d+"),
                origin);
        assertFalse(origin.contains(secret));
        Exception a = new Exception();
        a.initCause(new Exception(a));
        assertTrue(FailureOrigin.of(a).split(" <- ").length <= 6);
    }
}
