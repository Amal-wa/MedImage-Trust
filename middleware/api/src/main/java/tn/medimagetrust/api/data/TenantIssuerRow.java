package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

/** Établissement émetteur : numéro porté par W et nom affiché. */
@Entity(name = "TenantIssuer")
@Table(name = "tenant_issuer")
public class TenantIssuerRow {

    @Id
    @Column(name = "tenant_id", nullable = false)
    public UUID tenantId;

    @Column(name = "issuer_id", nullable = false)
    public int issuerId;

    @Column(name = "label", nullable = false)
    public String label;
}
