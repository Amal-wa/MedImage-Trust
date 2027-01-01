package tn.medimagetrust.api.data;

import jakarta.data.repository.Insert;
import jakarta.data.repository.Repository;
import org.hibernate.StatelessSession;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Qualifications des alertes du tenant de la session : lecture et ajout seulement. */
@Repository(dataStore = ApiPersistence.UNIT)
public interface AlertQualificationRepository {

    StatelessSession session();

    @Insert
    void insert(AlertQualificationRow qualification);

    /** Ajoute une qualification, puis relit la date écrite par la base. */
    default AlertQualificationRow add(AlertQualificationRow qualification) {
        insert(qualification);
        session().refresh(qualification);
        return qualification;
    }

    /** Dernière qualification de chacune de ces alertes, par numéro d'entrée ; absente si l'alerte n'en a aucune. */
    default Map<Long, AlertQualificationRow> latest(List<Long> alerts) {
        Map<Long, AlertQualificationRow> out = new HashMap<>();
        if (!alerts.isEmpty()) {
            session().createSelectionQuery("select q from AlertQualification q where q.id in (select max(p.id) "
                            + "from AlertQualification p where p.alertSeq in :alerts group by p.alertSeq)",
                            AlertQualificationRow.class)
                    .setParameterList("alerts", alerts).getResultList().forEach(q -> out.put(q.alertSeq, q));
        }
        return out;
    }
}
