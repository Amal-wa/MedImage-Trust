package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code etablissement} ({@code api/db/migration/V6__api_metier.sql}). Établissement du tenant :
 * identifiant d'émetteur sur 32 bits (charge W), unique sur la plateforme. Écrit par l'outil serveur des clés, lu par
 * api.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Etablissement")
@Table(name = "etablissement")
public class EtablissementEntity {

    @Id
    @Column(name = "issuer_id", nullable = false)
    int issuerId;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "libelle", nullable = false)
    String libelle;

    @Column(name = "cree_le", insertable = false, updatable = false)
    Instant creeLe;

    /** Pour Jakarta Persistence. */
    protected EtablissementEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public EtablissementEntity(int issuerId, String libelle) {
        this.issuerId = issuerId;
        this.libelle = libelle;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code issuer_id}. */
    public int issuerId() {
        return issuerId;
    }

    /** Colonne {@code libelle}. */
    public String libelle() {
        return libelle;
    }

    /** Colonne {@code cree_le}. */
    public Instant creeLe() {
        return creeLe;
    }
}
