package tn.medimagetrust.store;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.audit.AlertRule;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Listes fermées synchronisées : contraintes {@code CHECK … IN (…)} de {@code V6__api_metier.sql} = énumérations Java
 * du package {@code store} = énumérations du contrat {@code frontend/openapi/medimage.yaml}. Écarts voulus, écrits
 * ici : l'état {@code echec} d'une émission (interne : livraison interrompue, montré {@code refusee}) et les règles
 * {@code A1B} (montrée {@code A1}), {@code ANCHOR_FAILURE} et {@code VERIFICATION_STALE} (montrées {@code A7}),
 * absents du contrat.
 */
@DisplayName("Listes fermées : SQL (V6) = Java (store) = contrat OpenAPI")
class ApiSchemaSyncTest {

    private static final Path ROOT = Path.of("..", "..");
    private static final Path V6 = ROOT.resolve("middleware/api/db/migration/V6__api_metier.sql");
    private static final Path CONTRAT = ROOT.resolve("frontend/openapi/medimage.yaml");

    private static String read(Path p) {
        try {
            return Files.readString(p, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("fichier illisible : " + p, e);
        }
    }

    /** Valeurs de {@code CHECK (colonne IN ('a', 'b', …))} dans {@code CREATE TABLE table}. */
    static Set<String> sql(String table, String column) {
        String s = read(V6);
        Matcher t = Pattern.compile("(?s)CREATE TABLE " + table + " \\((.*?)\\n\\);").matcher(s);
        assertTrue(t.find(), "table absente de V6 : " + table);
        Matcher c = Pattern.compile("(?s)CHECK \\(" + column + " IN \\(([^)]*)\\)").matcher(t.group(1));
        assertTrue(c.find(), "CHECK IN absent : " + table + "." + column);
        Set<String> values = new LinkedHashSet<>();
        Matcher v = Pattern.compile("'([^']*)'").matcher(c.group(1));
        while (v.find()) {
            values.add(v.group(1));
        }
        assertFalse(values.isEmpty(), "liste vide : " + table + "." + column);
        return values;
    }

    /** Valeurs {@code enum} du schéma {@code schema} du contrat, ou de sa propriété {@code property}. */
    static Set<String> contrat(String schema, String property) {
        List<String> lines = read(CONTRAT).lines().toList();
        int start = lines.indexOf("    " + schema + ":");
        assertTrue(start >= 0, "schéma absent du contrat : " + schema);
        int end = start + 1;
        while (end < lines.size() && (lines.get(end).isBlank() || lines.get(end).startsWith("     "))) {
            end++;
        }
        List<String> block = lines.subList(start + 1, end);
        int from = 0;
        int indent = 4;
        if (property != null) {
            from = -1;
            for (int i = 0; i < block.size(); i++) {
                if (block.get(i).strip().startsWith(property + ":")) {
                    from = i;
                    indent = block.get(i).indexOf(property);
                    break;
                }
            }
            assertTrue(from >= 0, "propriété absente : " + schema + "." + property);
        }
        for (int i = from; i < block.size(); i++) {
            String l = block.get(i);
            if (i > from && property != null && !l.isBlank() && l.length() - l.stripLeading().length() <= indent) {
                break;
            }
            Matcher inline = Pattern.compile("enum: \\[([^]]*)]").matcher(l);
            if (inline.find()) {
                return Arrays.stream(inline.group(1).split(",")).map(String::strip)
                        .collect(Collectors.toCollection(LinkedHashSet::new));
            }
            if (l.strip().equals("enum:")) {
                Set<String> values = new LinkedHashSet<>();
                for (int j = i + 1; j < block.size() && block.get(j).strip().startsWith("- "); j++) {
                    values.add(block.get(j).strip().substring(2).strip());
                }
                return values;
            }
        }
        throw new AssertionError("enum absent : " + schema + (property == null ? "" : "." + property));
    }

    static <E extends Enum<E>> Set<String> java(Class<E> type, Function<E, String> code) {
        return Stream.of(type.getEnumConstants()).map(code).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    private static Set<String> plus(Set<String> base, String... extra) {
        Set<String> s = new LinkedHashSet<>(base);
        s.addAll(List.of(extra));
        return s;
    }

    @Test
    @DisplayName("Flux, modalité, états et motifs d'image, de décision, d'émission")
    void imagesEtEmissions() {
        assertEquals(java(Flux.class, Flux::code), contrat("Flux", null));
        for (String table : List.of("destinataire", "emission", "copie_recue")) {
            assertEquals(java(Flux.class, Flux::code), sql(table, "flux"), table);
        }
        assertEquals(java(Modalite.class, Modalite::code), contrat("Modalite", null));
        assertEquals(java(Modalite.class, Modalite::code), sql("image", "modalite"));
        assertEquals(java(Modalite.class, Modalite::code), sql("copie_recue", "modalite"));
        assertEquals(java(EtatImage.class, EtatImage::code), contrat("EtatImage", null));
        assertEquals(java(EtatImage.class, EtatImage::code), sql("image", "etat"));
        assertEquals(java(MotifNonMarquable.class, MotifNonMarquable::code), contrat("MotifNonMarquable", null));
        assertEquals(java(MotifNonMarquable.class, MotifNonMarquable::code), sql("image", "motif_non_marquable"));
        assertEquals(java(Decision.class, Decision::code), sql("decision_roni", "decision"));
        assertEquals(java(EtatEmission.class, EtatEmission::code), plus(contrat("EtatEmission", null), "echec"));
        assertEquals(java(EtatEmission.class, EtatEmission::code), sql("emission", "etat"));
        assertEquals(java(MotifEmission.class, MotifEmission::code), contrat("MotifEmission", null));
        assertEquals(java(MotifEmission.class, MotifEmission::code), sql("emission", "motif"));
    }

    @Test
    @DisplayName("Traitements, alertes, clés publiques, paramètres")
    void traitementsAlertesCles() {
        assertEquals(java(TypeTraitement.class, TypeTraitement::code), sql("traitement", "type"));
        assertEquals(java(EtatTraitement.class, EtatTraitement::code), contrat("EtatTraitement", null));
        assertEquals(java(EtatTraitement.class, EtatTraitement::code), sql("traitement", "etat"));
        assertEquals(java(Verdict.class, Verdict::code), contrat("Verification", "verdict"));
        assertEquals(java(Verdict.class, Verdict::code), sql("traitement", "verdict"));
        assertEquals(java(MotifVerification.class, MotifVerification::code), contrat("MotifVerification", null));
        assertEquals(java(MotifVerification.class, MotifVerification::code), sql("traitement", "motif"));
        assertEquals(java(ResultatAnalyse.class, ResultatAnalyse::code), contrat("Analyse", "resultat"));
        assertEquals(java(ResultatAnalyse.class, ResultatAnalyse::code), sql("traitement", "resultat"));
        assertEquals(java(Gravite.class, Gravite::code), contrat("Alerte", "gravite"));
        assertEquals(java(Gravite.class, Gravite::code), sql("alerte", "gravite"));
        assertEquals(java(AlertRule.class, AlertRule::name), sql("alerte", "regle"));
        assertEquals(java(AlertRule.class, AlertRule::name), plus(contrat("RegleAlerte", null), "A1B",
                "ANCHOR_FAILURE", "VERIFICATION_STALE"));
        assertEquals(java(UsageCle.class, UsageCle::code), contrat("UsageCle", null));
        assertEquals(java(UsageCle.class, UsageCle::code), sql("cle_publique", "usage"));
        assertEquals(java(StatutCle.class, StatutCle::code), contrat("ClePublique", "statut"));
        assertEquals(java(StatutCle.class, StatutCle::code), sql("cle_publique", "statut"));
        assertEquals(java(ParametreCle.class, ParametreCle::code), sql("parametre", "cle"));
    }

    @Test
    @DisplayName("Paramètres : bornes de la contrainte SQL = bornes Java, défaut dans les bornes")
    void bornesDesParametres() {
        String s = read(V6);
        for (ParametreCle p : ParametreCle.values()) {
            Matcher m = Pattern.compile("WHEN cle = '" + Pattern.quote(p.code())
                    + "'\\s+THEN valeur::integer BETWEEN (\\d+) AND (\\d+)").matcher(s);
            assertTrue(m.find(), "bornes SQL absentes : " + p.code());
            assertEquals(p.min(), Integer.parseInt(m.group(1)), p.code());
            assertEquals(p.max(), Integer.parseInt(m.group(2)), p.code());
            assertTrue(p.parse(Integer.toString(p.defaut())).isPresent(), p.code());
            assertTrue(p.parse(Integer.toString(p.max() + 1)).isEmpty(), p.code());
            assertTrue(p.parse("1e3").isEmpty() && p.parse("-1").isEmpty() && p.parse(null).isEmpty(), p.code());
        }
    }

    @Test
    @DisplayName("Test du test : une valeur absente d'un côté est détectée")
    void ecartDetecte() {
        Set<String> sansUne = new LinkedHashSet<>(new ArrayList<>(sql("image", "modalite")));
        sansUne.remove("MR");
        assertThrows(AssertionError.class, () -> assertEquals(java(Modalite.class, Modalite::code), sansUne));
        assertThrows(AssertionError.class, () -> sql("image", "colonne_absente"));
        assertThrows(AssertionError.class, () -> contrat("SchemaAbsent", null));
    }
}
