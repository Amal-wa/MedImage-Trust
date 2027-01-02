package tn.medimagetrust.api.data;

import jakarta.data.repository.Insert;
import jakarta.data.repository.Query;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

/** Traitements asynchrones du tenant de la session. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface JobRepository {

    StatelessSession session();

    @Insert
    void insert(ProcessingJobRow job);

    /** Traitement demandé par ce compte ; vide pour tout autre compte. */
    @Query("from ProcessingJob where id = :id and subject = :subject")
    Optional<ProcessingJobRow> job(UUID id, UUID subject);

    /** Fin normale, dans la transaction qui enregistre le résultat. Rend 0 si le délai est passé ou le traitement déjà clos. */
    @Query("update ProcessingJob set state = 'termine', finishedAt = :now "
            + "where id = :id and state = 'en_cours' and deadlineAt > :now")
    int complete(UUID id, Instant now);

    /** Fin d'un traitement. Rend 0 s'il était déjà terminé. */
    @Query("update ProcessingJob set state = :state, reason = :reason, finishedAt = :now "
            + "where id = :id and state = 'en_cours'")
    int finish(UUID id, String state, String reason, Instant now);

    /**
     * Traitements en cours créés depuis plus de {@code age}, tous établissements confondus : un nombre, rien d'autre. Un traitement
     * hors délai n'est plus en cours : un arrêt du serveur en laisse, et ils lèveraient l'alerte sans fin.
     */
    default int waitingLongerThan(Duration age, Instant now) {
        return session().createNativeQuery("SELECT processing_jobs_waiting(make_interval(secs => :age), :now)", Integer.class)
                .setParameter("age", (double) age.toSeconds()).setParameter("now", now).getSingleResult();
    }
}
