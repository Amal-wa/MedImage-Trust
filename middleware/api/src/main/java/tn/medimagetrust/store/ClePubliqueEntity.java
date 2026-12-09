package tn.medimagetrust.store;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.TenantId;

import java.time.Instant;
import java.util.UUID;

/**
 * Ligne de la table {@code cle_publique} ({@code api/db/migration/V6__api_metier.sql}). Clé publique Ed25519 brute (32
 * octets) du registre SEC-K05 : propre ou d'un autre établissement. Jamais de clé privée.
 *
 * <p>Les colonnes posées par la base (dates par défaut) ne sont ni insérées ni modifiées par Hibernate. Les mises à
 * jour passent par des requêtes ciblées de {@link ApiRepository} : le rôle {@code api_app} n'a le droit
 * {@code UPDATE} que sur quelques colonnes. Les octets sont copiés à la lecture.</p>
 */
@Entity(name = "ClePublique")
@Table(name = "cle_publique")
public class ClePubliqueEntity {

    @Id
    @Column(name = "id", nullable = false)
    UUID id;

    /** Tenant de la ligne : posé par Hibernate (tenant de la session, {@code DataSessions}), imposé aussi par la
     * sécurité au niveau des lignes de PostgreSQL. */
    @TenantId
    @Column(name = "tenant_id", nullable = false, updatable = false)
    UUID tenantId;

    @Column(name = "kid_libelle", nullable = false)
    String kidLibelle;

    @Column(name = "kid", nullable = false)
    int kid;

    @Column(name = "issuer_id", nullable = false)
    int issuerId;

    @Column(name = "etablissement", nullable = false)
    String etablissement;

    @Column(name = "usage", nullable = false)
    String usage;

    @Column(name = "cle", nullable = false)
    byte[] cle;

    @Column(name = "valide_du", nullable = false)
    Instant valideDu;

    @Column(name = "valide_au")
    Instant valideAu;

    @Column(name = "statut", nullable = false)
    String statut;

    @Column(name = "revoquee_le")
    Instant revoqueeLe;

    @Column(name = "motif_revocation")
    String motifRevocation;

    @Column(name = "propre", nullable = false)
    boolean propre;

    @Column(name = "cree_le", insertable = false, updatable = false)
    Instant creeLe;

    /** Pour Jakarta Persistence. */
    protected ClePubliqueEntity() {
    }

    /** Nouvelle ligne (colonnes posées par la base exclues). */
    public ClePubliqueEntity(UUID id, String kidLibelle, int kid, int issuerId, String etablissement, String usage,
                             byte[] cle, Instant valideDu, Instant valideAu, String statut, Instant revoqueeLe,
                             String motifRevocation, boolean propre) {
        this.id = id;
        this.kidLibelle = kidLibelle;
        this.kid = kid;
        this.issuerId = issuerId;
        this.etablissement = etablissement;
        this.usage = usage;
        this.cle = cle;
        this.valideDu = valideDu;
        this.valideAu = valideAu;
        this.statut = statut;
        this.revoqueeLe = revoqueeLe;
        this.motifRevocation = motifRevocation;
        this.propre = propre;
    }

    /** Tenant de la ligne. */
    public UUID tenantId() {
        return tenantId;
    }

    /** Colonne {@code id}. */
    public UUID id() {
        return id;
    }

    /** Colonne {@code kid_libelle}. */
    public String kidLibelle() {
        return kidLibelle;
    }

    /** Colonne {@code kid}. */
    public int kid() {
        return kid;
    }

    /** Colonne {@code issuer_id}. */
    public int issuerId() {
        return issuerId;
    }

    /** Colonne {@code etablissement}. */
    public String etablissement() {
        return etablissement;
    }

    /** Colonne {@code usage}. */
    public String usage() {
        return usage;
    }

    /** Colonne {@code cle}. */
    public byte[] cle() {
        return cle == null ? null : cle.clone();
    }

    /** Colonne {@code valide_du}. */
    public Instant valideDu() {
        return valideDu;
    }

    /** Colonne {@code valide_au}. */
    public Instant valideAu() {
        return valideAu;
    }

    /** Colonne {@code statut}. */
    public String statut() {
        return statut;
    }

    /** Colonne {@code revoquee_le}. */
    public Instant revoqueeLe() {
        return revoqueeLe;
    }

    /** Colonne {@code motif_revocation}. */
    public String motifRevocation() {
        return motifRevocation;
    }

    /** Colonne {@code propre}. */
    public boolean propre() {
        return propre;
    }

    /** Colonne {@code cree_le}. */
    public Instant creeLe() {
        return creeLe;
    }
}
