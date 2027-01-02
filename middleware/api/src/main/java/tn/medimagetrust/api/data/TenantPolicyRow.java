package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

/** Politique de l'établissement. La base crée la ligne à sa déclaration : émission dégradée permise (RM05, V19). Aucune
 * ligne, établissement non déclaré : émission dégradée interdite, deuxième personne non exigée, copies non marquées
 * acceptées à la réception. */
@Entity(name = "TenantPolicy")
@Table(name = "tenant_policy")
public class TenantPolicyRow {

    @Id
    @Column(name = "tenant_id", nullable = false)
    public UUID tenantId;

    @Column(name = "degraded_emission_allowed", nullable = false)
    public boolean degradedEmissionAllowed;

    /** La RONI doit être validée par une autre personne que celle qui a importé l'image. */
    @Column(name = "second_person_required", nullable = false)
    public boolean secondPersonRequired;

    /** Copie non marquée permise, avec un motif, pour les causes soumises à ce réglage, en plus de {@link #degradedEmissionAllowed}. */
    @Column(name = "burned_in_emission_allowed", nullable = false)
    public boolean burnedInEmissionAllowed;

    /** À la réception, toute copie non marquée est refusée ; vérifié par {@code deposit_reception}. */
    @Column(name = "reject_unmarked_copies", nullable = false)
    public boolean rejectUnmarkedCopies;

    /** Quotas quotidiens d'import ; {@code null} : valeur par défaut ({@code common.limit.ImportQuota}). */
    @Column(name = "import_files_account")
    public Integer importFilesAccount;

    @Column(name = "import_files_tenant")
    public Integer importFilesTenant;

    @Column(name = "import_mib_account")
    public Integer importMibAccount;

    @Column(name = "import_mib_tenant")
    public Integer importMibTenant;
}
