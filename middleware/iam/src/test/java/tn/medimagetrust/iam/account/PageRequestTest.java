package tn.medimagetrust.iam.account;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@DisplayName("Page demandée : curseur et taille analysés en un seul endroit")
class PageRequestTest {

    @Test
    @DisplayName("Absents : première page, 50 lignes ; valides : repris tels quels ; une ligne de plus est lue")
    void absentAndValid() {
        assertEquals(new PageRequest(PageRequest.START, 50), PageRequest.parse(null, null));
        assertEquals(new PageRequest("alice.h1_x-2", 1), PageRequest.parse("alice.h1_x-2", "1"));
        assertEquals(new PageRequest("a".repeat(64), 100), PageRequest.parse("a".repeat(64), "100"));
        assertEquals(101, PageRequest.parse(null, "100").readLimit());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "ab", "Alice", "alice ", " alice", "alice\n", "alice\0", "-alice", ".alice", "al ice",
            "alice'--", "alice%", "a/../b", "élodie", "ａlice", "alice\u202e", "null;"})
    @DisplayName("Curseur piégé : refus net, jamais la première page")
    void badCursor(String cursor) {
        assertThrows(IllegalArgumentException.class, () -> PageRequest.parse(cursor, null));
        assertThrows(IllegalArgumentException.class, () -> PageRequest.parse(cursor, "10"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "0", "-1", "+5", "05", "101", "1e2", "2147483648", "4294967297", "１０", " 5", "5\n"})
    @DisplayName("Taille piégée : refus net")
    void badSize(String size) {
        assertThrows(IllegalArgumentException.class, () -> PageRequest.parse(null, size));
        assertThrows(IllegalArgumentException.class, () -> PageRequest.parse("alice", size));
    }
}
