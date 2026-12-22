package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

/** Politique de l'établissement ; aucune ligne : tout est refusé. */
@Entity(name = "TenantPolicy")
@Table(name = "tenant_policy")
public class TenantPolicyRow {

    @Id
    @Column(name = "tenant_id", nullable = false)
    public UUID tenantId;

    @Column(name = "degraded_emission_allowed", nullable = false)
    public boolean degradedEmissionAllowed;
}
