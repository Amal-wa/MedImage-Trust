package tn.medimagetrust.iam.account;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.Roles;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Code d'activation : forme, saisie tolérante, tirages distincts ; règles de rôles")
class ActivationCodeTest {

    @Test
    @DisplayName("16 caractères sans ambiguïté, affichés par quatre ; minuscules, espaces et tirets acceptés")
    void form() {
        SecureRandom random = new SecureRandom();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 500; i++) {
            String code = ActivationCode.generate(random);
            String shown = ActivationCode.display(code);
            assertTrue(shown.matches("[A-HJKMNP-Z2-9]{4}(-[A-HJKMNP-Z2-9]{4}){3}"), shown);
            assertEquals(code, ActivationCode.canonical(shown));
            assertEquals(code, ActivationCode.canonical(" " + shown.toLowerCase(java.util.Locale.ROOT).replace('-', ' ')));
            assertTrue(seen.add(code), "tirage répété");
        }
    }

    @Test
    @DisplayName("Saisie refusée : absente, trop courte, trop longue, caractère hors alphabet")
    void refused() {
        for (String s : new String[] {null, "", "ABCD", "ABCDABCDABCDABCDA", "ABCDABCDABCDABC0", "ABCDABCDABCDABCI",
            "ABCD_ABCD_ABCD_ABCD", "A".repeat(100)}) {
            assertNull(ActivationCode.canonical(s), s);
        }
    }

    @Test
    @DisplayName("Administrateur seul ; service jamais attribuable")
    void roles() {
        assertTrue(AccountService.compatible(List.of(Roles.ADMINISTRATEUR)));
        assertTrue(AccountService.compatible(List.of(Roles.CLINICIEN, Roles.SPECIALISTE)));
        for (String r : Roles.ALL) {
            if (!r.equals(Roles.ADMINISTRATEUR)) {
                assertFalse(AccountService.compatible(List.of(r, Roles.ADMINISTRATEUR)), r);
            }
            assertEquals(!r.equals(Roles.SERVICE), AccountService.assignableRoles(List.of(r)), r);
        }
        assertFalse(AccountService.assignableRoles(List.of()));
    }
}
