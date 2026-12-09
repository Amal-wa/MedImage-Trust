package tn.medimagetrust.store;

import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Dépôt Jakarta Data des registres métier d'api ; implémentation générée par {@code hibernate-processor}
 * ({@code ApiRepository_}), construite sur la session de {@code DataSessions.inTransaction(tenant, …)} : toute
 * requête est filtrée par le tenant de la session ({@code @TenantId}) et par la sécurité au niveau des lignes.
 *
 * <p>Requêtes JDQL paramétrées ; les mises à jour ne touchent que les colonnes ouvertes au rôle {@code api_app}. La
 * livraison d'une copie à un autre tenant passe par la fonction SQL {@code livrer_copie}, appelée par
 * {@link #livrerCopie} seulement (seule écriture hors du tenant de session, voir
 * {@code middleware/api/docs/registres.md}).</p>
 */
@Repository(dataStore = "api")
public interface ApiRepository {

    /** Méthode d'accès à la ressource (Jakarta Data 1.0), pour les appels de fonctions SQL. */
    StatelessSession session();

    // ----------------------------------------------------------------- établissement

    /**
     * Tenant actif de ce nom (outil serveur des clés, compte d'administration membre de {@code iam_admin} : la table
     * {@code tenant} n'a pas de sécurité au niveau des lignes). Vide si inconnu ou suspendu.
     */
    default Optional<UUID> tenantActifParNom(String nom) {
        return session().createNativeQuery("SELECT id FROM tenant WHERE name = :nom AND status = 'active' "
                        + "AND id <> '00000000-0000-0000-0000-000000000000'", UUID.class)
                .setParameter("nom", nom)
                .getResultList().stream().findFirst();
    }

    @Find
    List<EtablissementEntity> etablissements();

    /** Établissement du tenant (outil serveur des clés, compte d'administration). */
    @Insert
    void insert(EtablissementEntity etablissement);

    // ----------------------------------------------------------------- images

    @Insert
    void insert(ImageEntity image);

    @Find
    Optional<ImageEntity> image(UUID id);

    @Query("update Image set etat = :etat, motifNonMarquable = :motif where id = :id")
    int changerEtatImage(UUID id, String etat, String motif);

    // ----------------------------------------------------------------- décisions RONI

    @Insert
    void insert(DecisionRoniEntity decision);

    @Query("from DecisionRoni where imageId = :imageId order by decideeLe desc, id desc")
    List<DecisionRoniEntity> decisions(UUID imageId);

    // ----------------------------------------------------------------- destinataires

    @Insert
    void insert(DestinataireEntity destinataire);

    @Find
    Optional<DestinataireEntity> destinataire(UUID id);

    // ----------------------------------------------------------------- émissions

    @Insert
    void insert(EmissionEntity emission);

    @Find
    Optional<EmissionEntity> emission(UUID id);

    /** Passe une émission en cours à son état final (un seul passage, garde SQL {@code emission_garde}). */
    @Query("update Emission set etat = :etat, motif = :motif where id = :id and etat = 'en_cours'")
    int terminerEmission(UUID id, String etat, String motif);

    /**
     * Livraison de la copie de l'émission {@code emissionId} (en cours, tenant de session = émetteur) au tenant
     * destinataire lu par la base dans {@code destinataire}. Rend ce tenant ; refus : exception (aucune ligne écrite).
     */
    default UUID livrerCopie(UUID emissionId, int kidStockage) {
        return session().createNativeQuery("SELECT livrer_copie(:emission, :kid)", UUID.class)
                .setParameter("emission", emissionId)
                .setParameter("kid", kidStockage)
                .getSingleResult();
    }

    /** Tenant destinataire d'une émission en cours de ce tenant ; vide si refusé. */
    default Optional<UUID> tenantDestinataire(UUID emissionId) {
        return Optional.ofNullable(session().createNativeQuery("SELECT tenant_destinataire(:emission)", UUID.class)
                .setParameter("emission", emissionId)
                .getSingleResult());
    }

    // ----------------------------------------------------------------- copies reçues

    @Find
    Optional<CopieRecueEntity> copieRecue(UUID id);

    // ----------------------------------------------------------------- clés publiques

    @Insert
    void insert(ClePubliqueEntity cle);

    @Find
    Optional<ClePubliqueEntity> cleParLibelle(String kidLibelle);

    @Query("from ClePublique order by issuerId, kid, usage")
    List<ClePubliqueEntity> cles();

    /** Clés propres actives (outil serveur des clés : rotation). */
    @Query("from ClePublique where propre = true and statut = 'active' order by kid, usage")
    List<ClePubliqueEntity> clesPropresActives();

    /** Clé active remplacée par une rotation (garde SQL : statut à sens unique). */
    @Query("update ClePublique set statut = 'remplacee', valideAu = :valideAu where id = :id and statut = 'active'")
    int remplacerCle(UUID id, java.time.Instant valideAu);

    // ----------------------------------------------------------------- traitements

    @Insert
    void insert(TraitementEntity traitement);

    @Find
    Optional<TraitementEntity> traitement(UUID id);

    // ----------------------------------------------------------------- alertes

    @Query("from Alerte order by horodatage desc, id")
    List<AlerteEntity> alertes();

    // ----------------------------------------------------------------- paramètres

    @Insert
    void insert(ParametreEntity parametre);

    @Find
    Optional<ParametreEntity> parametre(String cle);
}
