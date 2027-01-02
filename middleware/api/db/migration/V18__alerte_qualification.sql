-- =============================================================================
-- MedImage-Trust : qualification des alertes, hors du journal. Après V17__usage_limits.sql. PostgreSQL 18.
-- Exigence BF10, cas d'utilisation CU10 : qualifier une alerte sans modifier le journal.
--
-- alerte_qualification : une ligne par qualification. Une nouvelle qualification ajoute une ligne ; la plus récente
-- (plus grand id) fait foi. Le journal (audit_log) n'est ni modifié ni complété par cette migration.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.import_usage') IS NULL THEN
    RAISE EXCEPTION 'V18__alerte_qualification : V17__usage_limits.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- Pas de clé étrangère vers audit_log : elle bloquerait la purge de rétention du journal (audit_purge_through). api
-- contrôle l'existence de l'alerte, dans l'établissement, avant chaque ajout. Même choix que security_alert (V16).
CREATE TABLE alerte_qualification (
  id          BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tid         UUID        NOT NULL REFERENCES tenant (id),
  alerte_seq  BIGINT      NOT NULL CHECK (alerte_seq > 0),     -- audit_log.seq de l'événement ALERT_RAISED
  statut      TEXT        NOT NULL CHECK (statut IN ('aucun', 'examinee', 'faux_positive', 'enquete_ouverte')),
  commentaire TEXT        CHECK (length(commentaire) <= 500),
  auteur      TEXT        NOT NULL,
  horodatage  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX alerte_qualification_alerte ON alerte_qualification (tid, alerte_seq);
COMMENT ON TABLE alerte_qualification IS
  'Qualifications des alertes (CU10), séparées du journal. Ajout seul : la plus récente de chaque alerte fait foi.';
COMMENT ON COLUMN alerte_qualification.statut IS '« aucun » vaut « jamais qualifiée » ; l''API ne l''écrit pas.';
COMMENT ON COLUMN alerte_qualification.commentaire IS 'Texte libre : jamais journalisé.';

-- Cloisonnement par établissement.
REVOKE ALL ON alerte_qualification FROM PUBLIC;
ALTER TABLE alerte_qualification ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerte_qualification FORCE ROW LEVEL SECURITY;
CREATE POLICY alerte_qualification_tenant ON alerte_qualification
  USING (tid = public.medimage_current_tenant())
  WITH CHECK (tid = public.medimage_current_tenant());

-- Ajout seul, pour tout rôle.
CREATE TRIGGER alerte_qualification_no_change BEFORE UPDATE OR DELETE ON alerte_qualification
  FOR EACH ROW EXECUTE FUNCTION api_forbid_change();
CREATE TRIGGER alerte_qualification_no_truncate BEFORE TRUNCATE ON alerte_qualification
  FOR EACH STATEMENT EXECUTE FUNCTION api_forbid_change();

-- api_app : lecture et ajout seulement ; id et horodatage sont écrits par la base (non accordés à l'insertion).
GRANT SELECT ON alerte_qualification TO api_app;
GRANT INSERT (tid, alerte_seq, statut, commentaire, auteur) ON alerte_qualification TO api_app;

ALTER TABLE alerte_qualification OWNER TO api_owner;
