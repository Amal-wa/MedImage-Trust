package tn.medimagetrust.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

@DisplayName("Incertitude du banc des objectifs : intervalle exact à 95 %")
class ObjectiveReportTest {

    @Test
    @DisplayName("Aucun échec ou que des succès : forme exacte 1 − 0,025^(1/n) ; autre cas : valeurs de référence")
    void exactInterval() {
        for (int n : new int[] {20, 100, 3000}) {
            double bound = 1 - Math.pow(0.025, 1.0 / n);
            assertEquals(0, ObjectiveReport.lower(0, n));
            assertEquals(bound, ObjectiveReport.upper(0, n), 1e-9);
            assertEquals(1 - bound, ObjectiveReport.lower(n, n), 1e-9);
            assertEquals(1, ObjectiveReport.upper(n, n));
        }
        // 5 succès sur 10 : [0,1871 ; 0,8129].
        assertEquals(0.1871, ObjectiveReport.lower(5, 10), 1e-4);
        assertEquals(0.8129, ObjectiveReport.upper(5, 10), 1e-4);
    }
}
