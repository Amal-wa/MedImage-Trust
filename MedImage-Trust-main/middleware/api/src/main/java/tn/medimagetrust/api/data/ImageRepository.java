package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import jakarta.data.repository.Find;
import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Images importées du tenant de la session, et décisions sur leur masque RONI. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface ImageRepository {

    StatelessSession session();

    @Find
    Optional<ImageRow> image(UUID id);

    @Query("from Image where importedAt <= :at and (importedAt < :at or id > :id) order by importedAt desc, id")
    List<ImageRow> after(Instant at, UUID id, Limit limit);

    /** Page suivante, de la plus récente à la plus ancienne. */
    default Page<ImageRow> page(Page.Position from, int size) {
        return Page.of(after(from.at(), from.id(), Limit.of(size + 1)), size,
                row -> new Page.Position(row.importedAt, row.id));
    }

    @Insert
    void insert(ImageRow image);

    /** Masque proposé par l'analyse. Rend 0 si l'image n'attendait pas d'analyse. */
    @Query("update Image set state = 'roni_proposee', roniMaskSha256 = :mask, roniBlocks = :blocks, "
            + "roniProfileVersion = :profile where id = :id and state = 'analyse_en_cours'")
    int proposeMask(UUID id, byte[] mask, int blocks, short profile);

    /** La base exige la décision « valider » du même masque ({@code image_check_update}). */
    @Query("update Image set state = 'marquable' where id = :id and state = 'roni_proposee'")
    int markable(UUID id);

    @Query("update Image set state = 'non_marquable', notMarkableReason = :reason "
            + "where id = :id and state <> 'non_marquable'")
    int notMarkable(UUID id, String reason);

    @Insert
    void insert(RoniDecisionRow decision);

    @Find
    Optional<RoniDecisionRow> decision(UUID imageId);

    /** Texte incrusté signalé par une personne : 1, sinon 0. L'annotation déclarée par le fichier est dans l'image. */
    @Query("select count(this) from RoniDecision where imageId = :image and reason = 'texte_incruste'")
    long burnedText(UUID image);

    /** Parmi ces fichiers chiffrés, ceux qu'aucune image, copie émise ni copie reçue ne désigne, tous établissements confondus. */
    default List<UUID> orphanFiles(List<UUID> files) {
        return session().createNativeQuery("SELECT f FROM orphan_files(:files) AS f", UUID.class)
                .setParameter("files", files.toArray(UUID[]::new)).getResultList();
    }
}
