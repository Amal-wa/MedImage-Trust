package tn.medimagetrust.iam.store.data;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

/**
 * Ligne du registre des tenants (table {@code tenant}, {@code api/db/migration/V2__audit_log_multi_tenant.sql}) : identifiant
 * opaque, nom, statut. Pas de colonne de tenant ni de sécurité au niveau des lignes : le registre ne contient rien
 * d'un établissement. {@code legacy_default}, {@code legacy_chain} et {@code created_at} ne sont pas lus (valeurs par
 * défaut posées par la base ; l'outil d'administration n'a pas le droit de les écrire).
 */
@Entity(name = "Tenant")
@Table(name = "tenant")
public class TenantEntity {

    /** Statut d'un tenant actif (seul statut qui permet la connexion). */
    public static final String ACTIVE = "active";
    /** Statut d'un tenant suspendu. */
    public static final String SUSPENDED = "suspended";

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    @Column(name = "name", nullable = false)
    String name;

    @Column(name = "status", nullable = false)
    String status;

    /** Pour Jakarta Persistence. */
    protected TenantEntity() {
    }

    TenantEntity(UUID id, String name, String status) {
        this.id = id;
        this.name = name;
        this.status = status;
    }
}
