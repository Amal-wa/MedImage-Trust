package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.TenantId;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code traitement} ({@code api/db/migration/V6__api_metier.sql}). Vérification ou analyse
 * asynchrone : entrée (condensat du fichier, demandeur) immuable, résultat écrit une fois.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Traitement")
@Table(name = "traitement")
public class TraitementEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "type", nullable = false)
    String type;

    @Column(name = "etat", nullable = false)
    String etat;

    @Column(name = "verdict")
    String verdict;

    @Column(name = "motif")
    String motif;

    @Column(name = "resultat")
    String resultat;

    @Column(name = "seuil")
    Double seuil;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "accuses")
    String accuses;

    @Column(name = "emission_id")
    UUID emissionId;

    @Column(name = "sha256_fichier", nullable = false)
    byte[] sha256Fichier;

    @Column(name = "demandeur", nullable = false)
    UUID demandeur;

    @Column(name = "cree_le", insertable = false, updatable = false)
    Instant creeLe;

    @Column(name = "termine_le")
    Instant termineLe;

    /** Pour Jakarta Persistence. */
    protected TraitementEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public TraitementEntity(UUID id, String type, String etat, String verdict, String motif, String resultat,
                            Double seuil, String accuses, UUID emissionId, byte[] sha256Fichier, UUID demandeur,
                            Instant termineLe) {
        this.id = id;
        this.type = type;
        this.etat = etat;
        this.verdict = verdict;
        this.motif = motif;
        this.resultat = resultat;
        this.seuil = seuil;
        this.accuses = accuses;
        this.emissionId = emissionId;
        this.sha256Fichier = sha256Fichier;
        this.demandeur = demandeur;
        this.termineLe = termineLe;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code type}. */
    public String type() {
        return type;
    }

    /** Colonne {@code etat}. */
    public String etat() {
        return etat;
    }

    /** Colonne {@code verdict}. */
    public String verdict() {
        return verdict;
    }

    /** Colonne {@code motif}. */
    public String motif() {
        return motif;
    }

    /** Colonne {@code resultat}. */
    public String resultat() {
        return resultat;
    }

    /** Colonne {@code seuil}. */
    public Double seuil() {
        return seuil;
    }

    /** Colonne {@code accuses}. */
    public String accuses() {
        return accuses;
    }

    /** Colonne {@code emission_id}. */
    public UUID emissionId() {
        return emissionId;
    }

    /** Colonne {@code sha256_fichier}. */
    public byte[] sha256Fichier() {
        return sha256Fichier == null ? null : sha256Fichier.clone();
    }

    /** Colonne {@code demandeur}. */
    public UUID demandeur() {
        return demandeur;
    }

    /** Colonne {@code cree_le}. */
    public Instant creeLe() {
        return creeLe;
    }

    /** Colonne {@code termine_le}. */
    public Instant termineLe() {
        return termineLe;
    }
}
