package tn.medimagetrust.fingerprint;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.bench.AttackBench;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Alerte CodeQL {@code java/insecure-randomness} sur {@link HmacSha256Prf} : la clé vient de
 * {@code new Random(TEST_SEED_BENCH)} dans {@link AttackBench}, pour que le banc de robustesse soit reproductible
 * (mêmes empreintes, mêmes copies, mêmes seuils d'une exécution à l'autre). Ces deux classes ne vivent que dans les
 * sources de test : jamais compilées dans {@code target/classes}, donc absentes du WAR ; le code de production
 * n'utilise que {@link CryptoPrf} (K_F dérivée par HKDF) et la règle ArchUnit 8 y interdit {@code java.util.Random}.
 */
@DisplayName("Aléa à graine fixe : réservé aux sources de test, absent du code de production")
class TestOnlyRandomnessTest {

    @Test
    @DisplayName("HmacSha256Prf et AttackBench sont chargées depuis test-classes, jamais depuis target/classes")
    void loadedFromTestClassesOnly() throws Exception {
        for (Class<?> c : new Class<?>[] {HmacSha256Prf.class, AttackBench.class}) {
            String location = Path.of(c.getProtectionDomain().getCodeSource().getLocation().toURI()).toString()
                    .replace('\\', '/');
            assertTrue(location.endsWith("/target/test-classes"), c.getSimpleName() + " chargée depuis " + location);
            String file = c.getName().replace('.', '/') + ".class";
            assertFalse(Files.exists(Path.of("target", "classes").resolve(file)), file + " dans target/classes");
        }
    }

    @Test
    @DisplayName("Le code de production (import ArchUnit sans tests) ne contient ni ne référence ces classes")
    void absentFromProductionCode() {
        JavaClasses production = new ClassFileImporter().withImportOption(new ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust");
        assertTrue(production.size() > 0, "code de production importé");
        assertFalse(production.contain(HmacSha256Prf.class), "HmacSha256Prf dans le code de production");
        assertFalse(production.contain(AttackBench.class), "AttackBench dans le code de production");
        production.forEach(c -> c.getDirectDependenciesFromSelf().forEach(d -> {
            String target = d.getTargetClass().getName();
            assertFalse(target.equals(HmacSha256Prf.class.getName()) || target.equals(AttackBench.class.getName()),
                    c.getName() + " dépend de " + target);
        }));
    }
}
