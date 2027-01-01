package tn.medimagetrust.bench;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/**
 * Rapport du banc des objectifs : une page par objectif dans {@code target/objectifs}, recopiée dans le résumé du job
 * « objectifs ». Des nombres et des noms de fichiers du manifeste, jamais un pixel ni un attribut DICOM.
 */
public final class ObjectiveReport {
    private static final Path DIR = Path.of("target", "objectifs");
    /** Une queue de l'intervalle à 95 %. */
    private static final double TAIL = 0.025;

    private ObjectiveReport() {}

    /** Écrit la page {@code name} ; l'ordre des noms est celui du résumé. */
    public static void write(String name, String title, String body) throws IOException {
        Files.createDirectories(DIR);
        Files.writeString(DIR.resolve(name + ".md"), "### " + title + "\n\n" + body.strip() + "\n\n", StandardCharsets.UTF_8);
    }

    /** « k / n, soit x % [bas % ; haut %] » : intervalle exact de Clopper et Pearson à 95 %. */
    public static String rate(int k, int n) {
        return String.format(Locale.FRENCH, "%d / %d, soit %.2f %% [%.2f %% ; %.2f %%]", k, n, 100.0 * k / n, 100 * lower(k, n),
                100 * upper(k, n));
    }

    static double lower(int k, int n) {
        return k == 0 ? 0 : solve(p -> 1 - cumulative(k - 1, n, p), true);
    }

    static double upper(int k, int n) {
        return k == n ? 1 : solve(p -> cumulative(k, n, p), false);
    }

    private static double solve(java.util.function.DoubleUnaryOperator tail, boolean increasing) {
        double lo = 0;
        double hi = 1;
        for (int i = 0; i < 60; i++) {
            double mid = (lo + hi) / 2;
            if (tail.applyAsDouble(mid) < TAIL == increasing) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        return (lo + hi) / 2;
    }

    /** P(X ≤ k) pour une loi binomiale (n, p), termes calculés en logarithme. */
    private static double cumulative(int k, int n, double p) {
        double sum = 0;
        double logChoose = 0;
        for (int i = 0; i <= k; i++) {
            if (i > 0) {
                logChoose += Math.log(n - i + 1.0) - Math.log(i);
            }
            sum += Math.exp(logChoose + i * Math.log(p) + (n - i) * Math.log1p(-p));
        }
        return Math.min(1, sum);
    }
}
