package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

/** Politique de l'établissement ; aucune ligne : émission dégradée interdite, deuxième personne non exigée. */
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
}
