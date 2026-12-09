package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code destinataire} ({@code api/db/migration/V6__api_metier.sql}). Destinataire autorisé : compte
 * d'un tenant (le même ou un autre) pour un flux.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Destinataire")
@Table(name = "destinataire")
public class DestinataireEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "destinataire_tenant", nullable = false)
    UUID destinataireTenant;

    @Column(name = "destinataire_compte", nullable = false)
    UUID destinataireCompte;

    @Column(name = "flux", nullable = false)
    String flux;

    @Column(name = "libelle", nullable = false)
    String libelle;

    @Column(name = "etablissement_libelle", nullable = false)
    String etablissementLibelle;

    @Column(name = "actif", nullable = false)
    boolean actif;

    @Column(name = "cree_le", insertable = false, updatable = false)
    Instant creeLe;

    /** Pour Jakarta Persistence. */
    protected DestinataireEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public DestinataireEntity(UUID id, UUID destinataireTenant, UUID destinataireCompte, String flux, String libelle,
                              String etablissementLibelle, boolean actif) {
        this.id = id;
        this.destinataireTenant = destinataireTenant;
        this.destinataireCompte = destinataireCompte;
        this.flux = flux;
        this.libelle = libelle;
        this.etablissementLibelle = etablissementLibelle;
        this.actif = actif;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code destinataire_tenant}. */
    public UUID destinataireTenant() {
        return destinataireTenant;
    }

    /** Colonne {@code destinataire_compte}. */
    public UUID destinataireCompte() {
        return destinataireCompte;
    }

    /** Colonne {@code flux}. */
    public String flux() {
        return flux;
    }

    /** Colonne {@code libelle}. */
    public String libelle() {
        return libelle;
    }

    /** Colonne {@code etablissement_libelle}. */
    public String etablissementLibelle() {
        return etablissementLibelle;
    }

    /** Colonne {@code actif}. */
    public boolean actif() {
        return actif;
    }

    /** Colonne {@code cree_le}. */
    public Instant creeLe() {
        return creeLe;
    }
}
