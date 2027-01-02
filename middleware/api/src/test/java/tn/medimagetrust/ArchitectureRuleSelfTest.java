package tn.medimagetrust;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.api.rest.HealthResource;
import tn.medimagetrust.archfixture.DataSourceJdbc;
import tn.medimagetrust.archfixture.Dcm4cheOutsideDicom;
import tn.medimagetrust.archfixture.JulOutsideLog;
import tn.medimagetrust.archfixture.ManualJdbc;
import tn.medimagetrust.archfixture.SystemLoggerOutsideLog;
import tn.medimagetrust.archfixture.TenantBlindVerifier;
import tn.medimagetrust.archfixture.UnsecuredResource;
import tn.medimagetrust.dicom.ArchFixtureDicomToCrypto;
import tn.medimagetrust.stego.ArchFixtureStegoToWatermark;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Test du test : les règles 1, 4, 10 à 14, 16 et 17 de {@link ArchitectureTest} détectent bien une violation. */
class ArchitectureRuleSelfTest {

    @Test
    @DisplayName("Règle 1 : une méthode @GET sans annotation de sécurité est détectée (la CI deviendrait rouge)")
    void denyByDefaultDetectsUnsecuredResource() {
        JavaClasses fixture = new ClassFileImporter().importClasses(UnsecuredResource.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> ArchitectureTest.R1_REFUS_PAR_DEFAUT.check(fixture));
        assertTrue(e.getMessage().contains("UnsecuredResource.oubli()"), e.getMessage());
    }

    @Test
    @DisplayName("Règle 1 : la ressource de production /api/health (@PermitAll) est acceptée")
    void denyByDefaultAcceptsSecuredResource() {
        ArchitectureTest.R1_REFUS_PAR_DEFAUT.check(new ClassFileImporter().importClasses(HealthResource.class));
    }

    @Test
    @DisplayName("Règle 10 : une classe de dicom qui dépend de crypto est détectée")
    void dicomDependingOnCryptoIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(ArchFixtureDicomToCrypto.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R10_DICOM.check(fixture));
    }

    @Test
    @DisplayName("Règle 4 : audit → common.log est détecté ; audit → common.audit est permis")
    void auditMayOnlyUseCommonAudit() {
        JavaClasses bad = new ClassFileImporter().importClasses(tn.medimagetrust.audit.ArchFixtureAuditToCommonLog.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R4_AUDIT.check(bad));
        ArchitectureTest.R4_AUDIT.check(new ClassFileImporter()
                .importClasses(tn.medimagetrust.audit.ArchFixtureAuditToCommonAudit.class));
    }

    @Test
    @DisplayName("Règle 11 : une classe de stego qui dépend de watermark est détectée")
    void stegoDependingOnWatermarkIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(ArchFixtureStegoToWatermark.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R11_STEGO.check(fixture));
    }

    @Test
    @DisplayName("Règle 12 : dcm4che utilisé hors de dicom est détecté")
    void dcm4cheOutsideDicomIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(Dcm4cheOutsideDicom.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R12_DCM4CHE_DANS_DICOM.check(fixture));
    }

    @Test
    @DisplayName("Règle 13 : java.util.logging utilisé hors de common.log est détecté")
    void julOutsideLogIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(JulOutsideLog.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R13_JOURNAL_PAR_SAFELOG.check(fixture));
    }

    @Test
    @DisplayName("Règle 13 : System.getLogger utilisé hors de common.log est détecté")
    void systemLoggerOutsideLogIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(SystemLoggerOutsideLog.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R13_JOURNAL_PAR_SAFELOG.check(fixture));
    }

    @Test
    @DisplayName("Règle 14 : DriverManager et Connection.prepareStatement hors d'un dépôt Jakarta Data sont détectés")
    void manualJdbcIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(ManualJdbc.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> ArchitectureTest.R14_DONNEES_PAR_JAKARTA_DATA.check(fixture));
        assertTrue(e.getMessage().contains("DriverManager"), e.getMessage());
        assertTrue(e.getMessage().contains("prepareStatement"), e.getMessage());
    }

    @Test
    @DisplayName("Règle 14 : DataSource.getConnection et Statement, sans DriverManager, sont détectés")
    void dataSourceJdbcIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(DataSourceJdbc.class);
        assertThrows(AssertionError.class, () -> ArchitectureTest.R14_DONNEES_PAR_JAKARTA_DATA.check(fixture));
    }

    @Test
    @DisplayName("Règle 14 : la liste de révocation de core (dépôt Jakarta Data) est acceptée")
    void repositoryAccepted() {
        ArchitectureTest.R14_DONNEES_PAR_JAKARTA_DATA.check(new ClassFileImporter().importClasses(
                tn.medimagetrust.common.security.RepositoryTokenRevocationList.class,
                tn.medimagetrust.common.data.DataSessions.class));
    }

    @Test
    @DisplayName("Règle 13 : une classe hors de common.log qui journalise par SafeLog est acceptée")
    void safeLogAccepted() {
        ArchitectureTest.R13_JOURNAL_PAR_SAFELOG.check(new ClassFileImporter()
                .importClasses(tn.medimagetrust.common.error.ThrowableMapper.class));
    }

    @Test
    @DisplayName("Règle 16 : un vérificateur de jetons construit sans tenant (liste de révocation sans tid) est détecté")
    void tenantBlindVerifierIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(TenantBlindVerifier.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> ArchitectureTest.R16_VERIFICATEUR_PAR_TENANT.check(fixture));
        assertTrue(e.getMessage().contains("AccessTokenVerifier.<init>"), e.getMessage());
    }

    @Test
    @DisplayName("Règle 16 : le code de production (core compris) construit ses vérificateurs par ofTenants")
    void productionVerifiersUseTenants() {
        ArchitectureTest.R16_VERIFICATEUR_PAR_TENANT.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust"));
    }

    @Test
    @DisplayName("Règle 17 : une classe InMemory… est détectée ; le code de production n'en a aucune")
    void inMemoryClassIsDetected() {
        JavaClasses fixture = new ClassFileImporter().importClasses(tn.medimagetrust.audit.InMemoryAuditStore.class);
        AssertionError e = assertThrows(AssertionError.class,
                () -> ArchitectureTest.R17_PAS_DE_DOUBLURE_EN_MEMOIRE.check(fixture));
        assertTrue(e.getMessage().contains("InMemoryAuditStore"), e.getMessage());
        ArchitectureTest.R17_PAS_DE_DOUBLURE_EN_MEMOIRE.check(new ClassFileImporter()
                .withImportOption(new com.tngtech.archunit.core.importer.ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust"));
    }
}
