package tn.medimagetrust.bench;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.IntUnaryOperator;
import java.util.regex.Pattern;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.fingerprint.FingerprintEmbedder;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.fingerprint.TardosCodeGenerator;

/**
 * Section « Corpus réel » du banc : fichiers de docs/CORPUS.md lus dans {@code $MEDIMAGE_CORPUS_DIR} par
 * {@link DicomReader}, N copies par fichier marquable (N = 5 par défaut, {@code -Dbench.corpus.copies=N}), mêmes
 * scénarios que les fantômes (sans attaque, JPEG Q75, redimensionnement à 75 %, et le JPEG à fenêtre fixe, informatif),
 * extraction avec le B_eff du registre.
 *
 * <p>Critères bloquants (prompts 10b et 12), appliqués par {@link #exitCode} :</p>
 * <ol>
 *   <li>{@value #C1}</li>
 *   <li>{@value #C2}</li>
 *   <li>{@value #C3}</li>
 *   <li>{@value #C4}</li>
 *   <li>{@value #C5}</li>
 *   <li>{@value #C6}</li>
 * </ol>
 * <p>Rapporté sans bloquer : {@value #MG_LIMIT}</p>
 */
final class CorpusBench {
    static final String C1 = "chaque fichier du manifeste est lu sans rejet et porte le statut attendu figé dans "
            + "docs/CORPUS.md (« marquable », ou le code de non-marquabilité) ; un changement de statut fait échouer le "
            + "banc";
    static final String C2 = "pour chaque fichier marquable, le vrai destinataire est accusé dans toutes les copies, "
            + "sous JPEG Q75 et sous redimensionnement à 75 %";
    static final String C3 = "faux positifs ≤ 1 % par scénario, et aucune accusation sur l'image non marquée";
    static final String C4 = "PSNR minimal ≥ 40 dB";
    static final String C5 = "zéro refus MASK_UNSTABLE";
    static final String C6 = "au moins une série marquable en CT et en MR";
    /** Limite documentée de la mammographie, rapportée sans bloquer. */
    static final String MG_LIMIT = "MG : limite documentée, 16 bits réellement utilisés, pas de mode signé possible";

    /** Statut d'un fichier marquable dont toutes les copies ont été marquées. */
    static final String MARKABLE = "marquable";
    private static final Pattern FILE = Pattern.compile("[a-z0-9-]+\\.dcm");
    private static final Pattern STATUS = Pattern.compile("marquable|[A-Z_]{3,40}(:[A-Z_]{3,40})?");
    private static final long TEST_SEED_CORPUS = 0x434F5250L;

    private CorpusBench() {}

    /** Ligne du manifeste : fichier et statut attendu (colonne « Statut attendu »). */
    record ManifestEntry(String file, String expectedStatus) {}

    /**
     * Ligne d'un fichier : résultats du banc (absents si le fichier n'a pas été marqué), statut constaté et statut
     * attendu.
     */
    record FileResult(String file, String modality, int bitsStored, int effectiveBits, AttackBench.PhantomResult result,
                      String status, String expectedStatus) {
        boolean markable() { return MARKABLE.equals(status); }
    }

    /** Résultats de la section. */
    record Section(int copies, List<FileResult> files, int markingAttempts, int maskUnstable) {}

    /** Lignes du manifeste ; format validé (nom de fichier et statut). */
    static List<ManifestEntry> manifest(Path manifestPath) throws IOException {
        List<ManifestEntry> entries = new ArrayList<>();
        for (String line : Files.readAllLines(manifestPath, StandardCharsets.UTF_8)) {
            if (!line.startsWith("| ") || !line.contains(".dcm |")) continue;
            String[] cols = line.split("\\|", -1);
            if (cols.length < 11) throw new IllegalStateException("ligne de manifeste sans statut attendu");
            String file = cols[1].trim();
            String status = cols[9].trim();
            if (!FILE.matcher(file).matches() || !STATUS.matcher(status).matches()) {
                throw new IllegalStateException("ligne de manifeste invalide");
            }
            entries.add(new ManifestEntry(file, status));
        }
        return entries;
    }

    /** Section exécutée si {@code MEDIMAGE_CORPUS_DIR} est défini ; vide sinon. */
    static Optional<Section> run(Path manifestPath, int copies, FingerprintService service,
                                 FingerprintEmbedder embedder, TardosCodeGenerator generator, List<String> recipients)
            throws IOException {
        String dirName = System.getenv("MEDIMAGE_CORPUS_DIR");
        if (dirName == null || dirName.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(run(manifestPath, Path.of(dirName), copies, service, embedder, generator, recipients));
    }

    /** Section sur un manifeste et un dossier donnés. */
    static Section run(Path manifestPath, Path dir, int copies, FingerprintService service,
                       FingerprintEmbedder embedder, TardosCodeGenerator generator, List<String> recipients)
            throws IOException {
        List<FileResult> files = new ArrayList<>();
        int attempts = 0;
        int maskUnstable = 0;
        long index = 0;
        for (ManifestEntry entry : manifest(manifestPath)) {
            index++;
            String file = entry.file();
            Path path = dir.resolve(file);
            if (!Files.isRegularFile(path)) {
                files.add(new FileResult(file, "—", 0, 0, null, "absent du corpus", entry.expectedStatus()));
                continue;
            }
            byte[] bytes = Files.readAllBytes(path);
            DicomImage d;
            try {
                d = new DicomReader(DicomAuditSink.NONE).read(new ByteArrayInputStream(bytes), bytes.length);
            } catch (DicomRejectedException e) {
                files.add(new FileResult(file, "—", 0, 0, null, "rejeté à la lecture : " + e.reason(),
                        entry.expectedStatus()));
                continue;
            }
            if (!d.markability().markable()) {
                files.add(new FileResult(file, d.modality(), d.bitsStored(), d.image().effectiveBits(), null,
                        d.markability().name(),
                        entry.expectedStatus()));
                continue;
            }
            AttackBench.PhantomResult r = AttackBench.runImages(file, d.bitsStored(), TEST_SEED_CORPUS + (index << 32),
                    seed -> d.image(), copies, service, embedder, generator, recipients, IntUnaryOperator.identity());
            attempts += r.marked + r.refused;
            for (String code : r.refusals) {
                if (code.contains("MASK_UNSTABLE")) maskUnstable++;
            }
            files.add(new FileResult(file, d.modality(), d.bitsStored(), d.image().effectiveBits(), r, status(r),
                    entry.expectedStatus()));
        }
        return new Section(copies, files, attempts, maskUnstable);
    }

    /**
     * Statut constaté : {@code marquable} si toutes les copies sont marquées ; le code de refus si aucune ne l'est ;
     * {@code mixte : …} sinon (jamais attendu : fait échouer le critère 1).
     */
    static String status(AttackBench.PhantomResult r) {
        String codes = String.join(", ", new LinkedHashSet<>(r.refusals));
        if (r.refused == 0) return MARKABLE;
        if (r.marked == 0) return codes;
        return "mixte : " + codes;
    }

    /**
     * Applique les critères 1 à 6 (bloquants) : une ligne {@code ::error::} par critère violé, qui le nomme ; la limite
     * de la MG est rapportée par un {@code ::warning::}. Renvoie 1 si un critère bloquant échoue.
     */
    static int exitCode(Section s, PrintStream log) {
        boolean failed = false;
        for (FileResult f : s.files()) {
            if (!f.status().equals(f.expectedStatus())) {
                log.println("::error::Corpus réel, critère 1 (statut attendu) : " + f.file() + " : statut "
                        + f.status() + ", attendu " + f.expectedStatus());
                failed = true;
            }
            AttackBench.PhantomResult r = f.result();
            if (r == null || r.marked == 0) continue;
            for (String name : List.of("JPEG Q75", "redimensionnement 75 %")) {
                AttackBench.Scenario sc = r.scenarios.get(name);
                if (sc.analyses == 0 || sc.trueAccused < sc.analyses) {
                    log.printf(Locale.ROOT, "::error::Corpus réel, critère 2 (attribution) : %s, %s : vrai destinataire "
                            + "accusé dans %d copies sur %d%n", f.file(), name, sc.trueAccused, sc.analyses);
                    failed = true;
                }
            }
            for (AttackBench.Scenario sc : r.scenarios.values()) {
                if (!AttackBench.blocking(sc.name)) {
                    continue; // JPEG à fenêtre fixe : informatif
                }
                if (sc.falsePositiveRate() > AttackBench.MAX_FALSE_POSITIVE_RATE) {
                    log.printf(Locale.ROOT, "::error::Corpus réel, critère 3 (faux positifs) : %s, %s : %.2f %% > 1 %%%n",
                            f.file(), sc.name, 100 * sc.falsePositiveRate());
                    failed = true;
                }
            }
            if (r.unmarkedAccusations > 0) {
                log.printf(Locale.ROOT, "::error::Corpus réel, critère 3 (faux positifs) : %s : image non marquée "
                        + "accusée %d fois%n", f.file(), r.unmarkedAccusations);
                failed = true;
            }
            if (r.psnrMin < AttackBench.MIN_PSNR_DB) {
                log.printf(Locale.ROOT, "::error::Corpus réel, critère 4 (PSNR) : %s : PSNR minimal %.2f dB < 40 dB%n",
                        f.file(), r.psnrMin);
                failed = true;
            }
        }
        if (s.maskUnstable() > 0) {
            log.printf(Locale.ROOT, "::error::Corpus réel, critère 5 (MASK_UNSTABLE) : %d refus sur %d tentatives%n",
                    s.maskUnstable(), s.markingAttempts());
            failed = true;
        }
        Set<String> missing = missingRequiredModalities(s);
        if (!missing.isEmpty()) {
            log.println("::error::Corpus réel, critère 6 (CT et MR) : aucune série marquable en "
                    + String.join(", ", missing));
            failed = true;
        }
        if (modalitiesWithoutMarkableFile(s).contains("MG")) {
            log.println("::warning::Corpus réel, " + MG_LIMIT + " (non bloquant)");
        }
        return failed ? 1 : 0;
    }

    /** Modalités exigées par le critère 6 (CT, MR) sans aucun fichier marquable, présentes au corpus ou non. */
    static Set<String> missingRequiredModalities(Section s) {
        Set<String> missing = new TreeSet<>(List.of("CT", "MR"));
        for (FileResult f : s.files()) {
            if (f.markable()) missing.remove(f.modality());
        }
        return missing;
    }

    /** Modalités du corpus sans aucun fichier marquable. */
    static Set<String> modalitiesWithoutMarkableFile(Section s) {
        Set<String> all = new TreeSet<>();
        Set<String> markable = new TreeSet<>();
        for (FileResult f : s.files()) {
            if (f.modality().equals("—")) continue;
            all.add(f.modality());
            if (f.markable()) markable.add(f.modality());
        }
        all.removeAll(markable);
        return all;
    }

    static String markdown(Optional<Section> section) {
        StringBuilder sb = new StringBuilder("\n## Corpus réel\n\n");
        if (section.isEmpty()) {
            return sb.append("Non exécuté : `MEDIMAGE_CORPUS_DIR` absent (voir docs/CORPUS.md).\n").toString();
        }
        Section s = section.get();
        sb.append(String.format(Locale.ROOT, "Fichiers de docs/CORPUS.md ; %d copies par fichier marquable, chacune pour "
                + "un destinataire parmi %d ; extraction avec le B_eff du registre (Δ(B_eff) = 12 × 2^(B_eff − 8)) ; JPEG "
                + "dans la fenêtre de la dynamique réelle. Critères 1 à 6 bloquants, limite de la MG rapportée. Le "
                + "scénario « %s » (fenêtre fixe sur toute la plage stockée) est rapporté avec les mêmes colonnes, sans "
                + "entrer dans les critères : voir « Fenêtres du JPEG ».%n%n",
                s.copies(), AttackBench.RECIPIENTS, AttackBench.JPEG_FIXED));
        sb.append("| Fichier | Modalité | B | B_eff | Copies marquées (signées) | Scénario | Bits F relus | ")
                .append("Vrai destinataire accusé | Faux positifs | Image non marquée accusée | PSNR minimal (pic 2^B_eff − 1) |\n")
                .append("|---|---|---|---|---|---|---|---|---|---|---|\n");
        for (FileResult f : s.files()) {
            AttackBench.PhantomResult r = f.result();
            if (r == null || r.marked == 0) continue;
            for (AttackBench.Scenario sc : r.scenarios.values()) {
                if (sc.name.equals("sans attaque")) continue;
                sb.append(String.format(Locale.ROOT,
                        "| %s | %s | %d | %d | %d (%d) | %s | %s | %d / %d | %s | %d / %d | %.2f dB |%n",
                        f.file(), f.modality(), f.bitsStored(), f.effectiveBits(), r.marked, r.signedCopies, sc.name,
                        AttackBench.pct(sc.recovery()), sc.trueAccused, sc.analyses,
                        AttackBench.pct(sc.falsePositiveRate()), r.unmarkedAccusations, r.unmarkedAnalyses,
                        r.psnrMin));
            }
        }
        sb.append("\n### Statuts (critère 1)\n\n| Fichier | Modalité | B | B_eff | Statut constaté | Statut attendu | |\n")
                .append("|---|---|---|---|---|---|---|\n");
        for (FileResult f : s.files()) {
            sb.append(String.format(Locale.ROOT, "| %s | %s | %s | %s | %s | %s | %s |%n", f.file(), f.modality(),
                    f.bitsStored() == 0 ? "—" : String.valueOf(f.bitsStored()),
                    f.effectiveBits() == 0 ? "—" : String.valueOf(f.effectiveBits()), f.status(), f.expectedStatus(),
                    f.status().equals(f.expectedStatus()) ? "OK" : "ÉCHEC (critère 1)"));
        }

        sb.append(String.format(Locale.ROOT, "%n### MASK_UNSTABLE et T_SEARCH (critère 5)%n%n"
                + "Refus MASK_UNSTABLE : %d sur %d tentatives de marquage (T_SEARCH = %d, inchangé).%n",
                s.maskUnstable(), s.markingAttempts(), EmbeddingProfile.T_SEARCH));

        StringBuilder log = new StringBuilder();
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        int code;
        try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
            code = exitCode(s, out);
        }
        log.append(bytes.toString(StandardCharsets.UTF_8));
        sb.append("\n### Critères\n\n")
                .append("| # | Critère | Bloquant | Résultat |\n|---|---|---|---|\n");
        String[] texts = {C1, C2, C3, C4, C5, C6};
        for (int i = 0; i < texts.length; i++) {
            boolean ko = log.indexOf("critère " + (i + 1) + " ") >= 0;
            sb.append(String.format(Locale.ROOT, "| %d | %s | oui | %s |%n", i + 1, texts[i], ko ? "ÉCHEC" : "OK"));
        }
        boolean mgBlocked = modalitiesWithoutMarkableFile(s).contains("MG");
        sb.append(String.format(Locale.ROOT, "| — | %s | non | %s |%n", MG_LIMIT,
                mgBlocked ? "non marquable (limite)" : "marquable"));
        sb.append(code == 0 ? "\nCritères bloquants tenus.\n" : "\nAu moins un critère bloquant n'est pas tenu.\n");
        return sb.toString();
    }
}
