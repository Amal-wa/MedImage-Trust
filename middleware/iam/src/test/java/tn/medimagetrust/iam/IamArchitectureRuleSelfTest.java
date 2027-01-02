package tn.medimagetrust.iam;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.dicom.IamArchFixtureDicom;
import tn.medimagetrust.iam.archfixture.IamToDicom;
import tn.medimagetrust.iam.archfixture.IamToFuturePackage;
import tn.medimagetrust.iam.archfixture.IamManualJdbc;
import tn.medimagetrust.iam.archfixture.IamToStego;
import tn.medimagetrust.iam.archfixture.IamUsesHttpSession;
import tn.medimagetrust.iam.archfixture.IamTenantBlindVerifier;
import tn.medimagetrust.reporting.IamArchFixtureFuturePackage;
import tn.medimagetrust.stego.IamArchFixtureStego;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test du test : la règle 6 d'iam ({@link IamArchitectureTest#R6_IAM_NE_DEPEND_PAS_DE_API}) refuse toute dépendance
 * vers le code d'api, y compris les packages absents de l'ancienne liste (stego, dicom) et un package futur. Les classes
 * d'api sont absentes du classpath d'iam : des classes factices des sources de test en tiennent lieu.
 */
class IamArchitectureRuleSelfTest {

    private static void assertDetected(Class<?> iamClass, Class<?> apiClass) {
        JavaClasses fixture = new ClassFileImporter().importClasses(iamClass, apiClass);
        AssertionError e = assertThrows(AssertionError.class,
                () -> IamArchitectureTest.R6_IAM_NE_DEPEND_PAS_DE_API.check(fixture));
        assertTrue(e.getMessage().contains(apiClass.getName()), e.getMessage());
    }

    @Test
    @DisplayName("Règle 6 : une classe d'iam qui dépend de stego est détectée")
    void iamDependingOnStegoIsDetected() {
        assertDetected(IamToStego.class, IamArchFixtureStego.class);
    }

    @Test
    @DisplayName("Règle 6 : une classe d'iam qui dépend de dicom est détectée")
    void iamDependingOnDicomIsDetected() {
        assertDetected(IamToDicom.class, IamArchFixtureDicom.class);
    }

    @Test
    @DisplayName("Règle 6 : une classe d'iam qui dépend d'un futur package d'api est détectée sans modifier la règle")
    void iamDependingOnFuturePackageIsDetected() {
        assertDetected(IamToFuturePackage.class, IamArchFixtureFuturePackage.class);
    }

    @Test
    @DisplayName("Règle 14 : une classe d'iam qui ouvre une connexion JDBC à la main est détectée")
    void manualJdbcIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(IamManualJdbc.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> IamArchitectureTest.R14_DONNEES_PAR_JAKARTA_DATA.check(fixture));
        assertTrue(e.getMessage().contains("DriverManager"), e.getMessage());
    }

    @Test
    @DisplayName("Règle 14 : le code de production d'iam, outil CLI compris, passe par les dépôts")
    void productionUsesRepositories() {
        // DoNotIncludeTests ne reconnaît pas le jar de tests du module db : son seul package est écarté à la main.
        IamArchitectureTest.R14_DONNEES_PAR_JAKARTA_DATA.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .withImportOption(l -> !l.contains("/tn/medimagetrust/db/testsupport/"))
                .importPackages("tn.medimagetrust"));
    }

    @Test
    @DisplayName("Règle 6 : les classes de production d'iam, qui ne dépendent que de core, sont acceptées")
    void iamProductionClassesAccepted() {
        IamArchitectureTest.R6_IAM_NE_DEPEND_PAS_DE_API.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust"));
    }

    @Test
    @DisplayName("Règle 15 : une classe d'iam qui demande une session HTTP est détectée")
    void httpSessionIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(IamUsesHttpSession.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> IamArchitectureTest.R15_SANS_SESSION_HTTP.check(fixture));
        assertTrue(e.getMessage().contains("getSession"), e.getMessage());
    }

    @Test
    @DisplayName("Règle 15 : le code de production d'iam et de core, filtre sans session compris, est accepté")
    void productionHasNoHttpSession() {
        IamArchitectureTest.R15_SANS_SESSION_HTTP.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust"));
    }

    @Test
    @DisplayName("Règle 16 : un vérificateur de jetons construit sans tenant (liste de révocation sans tid) est détecté")
    void tenantBlindVerifierIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(IamTenantBlindVerifier.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> IamArchitectureTest.R16_VERIFICATEUR_PAR_TENANT.check(fixture));
        assertTrue(e.getMessage().contains("AccessTokenVerifier.<init>"), e.getMessage());
    }

    @Test
    @DisplayName("Règle 16 : le code de production (core compris) construit ses vérificateurs par ofTenants")
    void productionVerifiersUseTenants() {
        IamArchitectureTest.R16_VERIFICATEUR_PAR_TENANT.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust"));
    }

    @Test
    @DisplayName("Règle 17 : une classe InMemory… est détectée ; le code de production n'en a aucune")
    void inMemoryClassIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(tn.medimagetrust.iam.testsupport.InMemoryIamStore.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> IamArchitectureTest.R17_PAS_DE_DOUBLURE_EN_MEMOIRE.check(fixture));
        assertTrue(e.getMessage().contains("InMemoryIamStore"), e.getMessage());
        IamArchitectureTest.R17_PAS_DE_DOUBLURE_EN_MEMOIRE.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust"));
    }
}
