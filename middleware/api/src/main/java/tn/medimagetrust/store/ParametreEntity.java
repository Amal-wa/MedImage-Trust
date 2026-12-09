package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code parametre} ({@code api/db/migration/V6__api_metier.sql}). Paramètre du tenant : clé de
 * {@link ParametreCle}, valeur bornée.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "Parametre")
@Table(name = "parametre")
public class ParametreEntity {

    @Id
    @Column(name = "cle", nullable = false)
    String cle;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "valeur", nullable = false)
    String valeur;

    @Column(name = "modifie_par", nullable = false)
    UUID modifiePar;

    @Column(name = "modifie_le", nullable = false)
    Instant modifieLe;

    /** Pour Jakarta Persistence. */
    protected ParametreEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public ParametreEntity(String cle, String valeur, UUID modifiePar, Instant modifieLe) {
        this.cle = cle;
        this.valeur = valeur;
        this.modifiePar = modifiePar;
        this.modifieLe = modifieLe;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code cle}. */
    public String cle() {
        return cle;
    }

    /** Colonne {@code valeur}. */
    public String valeur() {
        return valeur;
    }

    /** Colonne {@code modifie_par}. */
    public UUID modifiePar() {
        return modifiePar;
    }

    /** Colonne {@code modifie_le}. */
    public Instant modifieLe() {
        return modifieLe;
    }
}
