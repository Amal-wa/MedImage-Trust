-- Tests de V19__emission_degradee_permise.sql (RM05, AC09, F09), sur la base laissée par 010. Base JETABLE,
-- superutilisateur ; lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Établissements déjà déclarés ============
-- K (006) : politique déjà enregistrée, à « non ». N (010) : déclaré avant V19, sans politique.
DO $$ BEGIN
  IF (SELECT degraded_emission_allowed FROM tenant_policy WHERE tenant_id = pg_temp.u('K')) IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'ECHEC : politique déjà enregistrée modifiée par la migration';
  END IF;
  IF (SELECT degraded_emission_allowed FROM tenant_policy WHERE tenant_id = pg_temp.u('N')) IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'ECHEC : établissement sans politique oublié par la migration';
  END IF;
  IF EXISTS (SELECT 1 FROM tenant_issuer i WHERE NOT EXISTS (SELECT 1 FROM tenant_policy p WHERE p.tenant_id = i.tenant_id)) THEN
    RAISE EXCEPTION 'ECHEC : établissement déclaré sans politique';
  END IF;
  RAISE NOTICE 'ok   politique enregistrée gardée ; absente, émission dégradée permise (RM05)';
END $$;

-- ============ Nouvel établissement, déclaré par l'outil d'administration ============
INSERT INTO tenant (id, name) VALUES (pg_temp.u('M'), 'site-m');
SELECT pg_temp.run('api_admin', pg_temp.u('M'), format('INSERT INTO tenant_issuer (tenant_id, issuer_id, label) VALUES (%L, nextval(''tenant_issuer_seq''), ''Site M'')', pg_temp.u('M')));
DO $$ BEGIN
  IF (SELECT concat_ws(' ', degraded_emission_allowed::text, second_person_required::text, burned_in_emission_allowed::text, reject_unmarked_copies::text)
        FROM tenant_policy WHERE tenant_id = pg_temp.u('M')) IS DISTINCT FROM 'true false false false' THEN
    RAISE EXCEPTION 'ECHEC : politique d''un nouvel établissement';
  END IF;
  RAISE NOTICE 'ok   nouvel établissement : émission dégradée permise, autres réglages inchangés (F09)';
END $$;

-- Un autre réglage ne la retire pas ; l'établissement peut toujours l'interdire, avec l'événement et l'alerte A5.
SELECT pg_temp.run('api_app', pg_temp.u('M'), 'SELECT tenant_policy_set(''second_person_required'', true, ''admin-m'', ''corr-m1'')');
SELECT pg_temp.run('api_app', pg_temp.u('M'), 'SELECT tenant_quota_set(''import_files_account'', 3, 200, ''admin-m'', ''corr-m2'')');
DO $$ BEGIN
  IF NOT (SELECT degraded_emission_allowed AND second_person_required AND import_files_account = 3 FROM tenant_policy WHERE tenant_id = pg_temp.u('M')) THEN
    RAISE EXCEPTION 'ECHEC : autre réglage, émission dégradée retirée';
  END IF;
  RAISE NOTICE 'ok   autre réglage changé : émission dégradée toujours permise';
END $$;
SELECT pg_temp.run('api_app', pg_temp.u('M'), 'SELECT tenant_policy_set(''degraded_emission_allowed'', false, ''admin-m'', ''corr-m3'')');
DO $$ BEGIN
  IF (SELECT degraded_emission_allowed FROM tenant_policy WHERE tenant_id = pg_temp.u('M'))
     OR (SELECT string_agg(type || ' ' || resource, ', ' ORDER BY seq) FROM audit_log WHERE tenant_id = pg_temp.u('M') AND corr = 'corr-m3')
        IS DISTINCT FROM 'ROLE_CHANGE policy_degraded_emission_allowed_off, ALERT_RAISED A5' THEN
    RAISE EXCEPTION 'ECHEC : interdiction par l''établissement';
  END IF;
  RAISE NOTICE 'ok   interdiction par l''établissement, inscrite avec l''alerte A5';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V19 SONT PASSES'; END $$;
