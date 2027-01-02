-- Préparation de 011, en version 18 : établissement N, déclaré avant V19 et sans politique. Base JETABLE, superutilisateur ;
-- lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

INSERT INTO tenant (id, name) VALUES (pg_temp.u('N'), 'site-n');
SELECT pg_temp.run('api_admin', pg_temp.u('N'), format('INSERT INTO tenant_issuer (tenant_id, issuer_id, label) VALUES (%L, nextval(''tenant_issuer_seq''), ''Site N'')', pg_temp.u('N')));
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM tenant_policy WHERE tenant_id = pg_temp.u('N')) THEN RAISE EXCEPTION 'ECHEC : politique créée avant V19'; END IF;
  RAISE NOTICE 'ok   établissement déclaré avant V19, sans politique';
END $$;
