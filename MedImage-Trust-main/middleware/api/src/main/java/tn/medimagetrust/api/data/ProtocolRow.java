package tn.medimagetrust.api.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.util.UUID;

/** Protocole de recherche, lié à un laboratoire destinataire. */
@Entity(name = "Protocol")
@Table(name = "protocol")
public class ProtocolRow {

    /** Tenant de la session, posé et filtré par Hibernate ; imposé aussi par la base (RLS). */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    public UUID tenantId;

    @Id
    @Column(name = "id", nullable = false)
    public UUID id;

    @Column(name = "label", nullable = false)
    public String label;

    @Column(name = "laboratory_id", nullable = false)
    public UUID laboratoryId;

    @Column(name = "token_allowed", nullable = false)
    public boolean tokenAllowed;

    @Column(name = "active", nullable = false)
    public boolean active;
}
