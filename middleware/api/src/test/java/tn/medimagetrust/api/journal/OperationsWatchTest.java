package tn.medimagetrust.api.journal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC-R04")
@DisplayName("SEC-R04 : hausse des fichiers rejetés")
class OperationsWatchTest {

    /** 96 quarts d'heure à {@code usual}, sauf 40 à 1000 ; le dernier à {@code last}. */
    private static boolean surge(long last, long usual) {
        long[] slots = new long[97];
        Arrays.fill(slots, usual);
        Arrays.fill(slots, 1, 41, 1000);
        slots[0] = last;
        return OperationsWatch.surge(slots);
    }

    @Test
    @DisplayName("SEC-R04 : plus de trois fois la médiane, à partir de dix rejets ; les pics passés ne comptent pas")
    void threshold() {
        assertFalse(surge(9, 0));
        assertTrue(surge(10, 0));
        assertFalse(surge(15, 5));
        assertTrue(surge(16, 5));
    }
}
