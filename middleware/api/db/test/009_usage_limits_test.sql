-- Tests de V17__usage_limits.sql, sur la base laissée par 008. Base JETABLE, superutilisateur ; lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure et droits ============
DO $$
DECLARE f TEXT; r TEXT; t TEXT; allowed TEXT[];
BEGIN
  FOR f, allowed IN SELECT * FROM (VALUES
      ('tenant_quota_set(text,integer,integer,text,text)', ARRAY['api_app']),
      ('usage_refused(uuid,uuid,text,text,integer,interval,integer,text,timestamptz)', '{}'::text[]),
      ('usage_take(uuid,text,integer,interval,boolean,integer,interval,integer,text,timestamptz)', ARRAY['api_app','iam_app']),
      ('import_take(uuid,bigint,integer,integer,integer,integer,integer,interval,integer,text,timestamptz)', ARRAY['api_app'])) v(f, allowed) LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner) = 'api_owner'
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à api_owner, avec search_path fixé', f;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','iam_account_manager','revocation_reader'] LOOP
      IF has_function_privilege(r, f, 'EXECUTE') <> (r = ANY (allowed)) THEN RAISE EXCEPTION 'ECHEC : droit de % sur %', r, f; END IF;
    END LOOP;
  END LOOP;
  FOREACH t IN ARRAY ARRAY['usage_counter','import_usage'] LOOP
    IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = t::regclass) THEN RAISE EXCEPTION 'ECHEC : % sans RLS forcée', t; END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin'] LOOP
      IF has_table_privilege(r, t, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') THEN RAISE EXCEPTION 'ECHEC : % accessible à %', t, r; END IF;
    END LOOP;
  END LOOP;
  IF has_any_column_privilege('api_app', 'tenant_policy', 'INSERT, UPDATE') OR has_column_privilege('api_admin', 'tenant_policy', 'import_files_account', 'INSERT, UPDATE') THEN
    RAISE EXCEPTION 'ECHEC : quota écrit sans tenant_quota_set';
  END IF;
  RAISE NOTICE 'ok   compteurs et quotas écrits par fonctions seulement';
END $$;

-- ============ Limite par compte : cloisonnée par établissement ============
CREATE FUNCTION pg_temp.take(p_tenant TEXT, p_at INTERVAL DEFAULT '0') RETURNS INTEGER LANGUAGE plpgsql AS $$
DECLARE v INTEGER;
BEGIN
  PERFORM set_config('medimage.tenant_id', pg_temp.u(p_tenant)::text, true);
  SET LOCAL ROLE api_app;
  v := usage_take(pg_temp.u('compte'), 'controle', 2, interval '1 minute', false, 5, interval '1 hour', 10, 'corr-1', now() + p_at);
  RESET ROLE;
  RETURN v;
END $$;
DO $$ BEGIN
  IF pg_temp.take('S1') <> 0 OR pg_temp.take('S1') <> 0 OR pg_temp.take('S1') <> 60 OR pg_temp.take('S1', '45 seconds') <> 15 THEN
    RAISE EXCEPTION 'ECHEC : limite ou attente fausse';
  END IF;
  IF pg_temp.take('S2') <> 0 THEN RAISE EXCEPTION 'ECHEC : compteur commun à deux établissements'; END IF;
  IF pg_temp.take('S1', '60 seconds') <> 0 THEN RAISE EXCEPTION 'ECHEC : fenêtre suivante refusée'; END IF;
  RAISE NOTICE 'ok   limite, attente, fenêtre suivante, un compteur par établissement';
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('S1'), format('SELECT usage_take(%L, ''autre'', 2, interval ''1 minute'', false, 5, interval ''1 hour'', 10, ''c'', now())', pg_temp.u('compte')), '23514', 'famille hors liste');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('S1'), format('SELECT usage_take(%L, ''import'', 0, interval ''1 minute'', false, 5, interval ''1 hour'', 10, ''c'', now())', pg_temp.u('compte')), '22023', 'limite nulle');
SELECT pg_temp.expect_fail('api_app', NULL, format('SELECT usage_take(%L, ''import'', 1, interval ''1 minute'', false, 5, interval ''1 hour'', 10, ''c'', now())', pg_temp.u('compte')), '22023', 'limite sans tenant de session');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('S1'), format('SELECT import_take(%L, 0, 1, 1, 80, 80, 5, interval ''1 hour'', 10, ''c'', now())', pg_temp.u('compte')), '22023', 'import de taille nulle');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('S1'), format('SELECT import_take(%L, 1, 1, 1, 80, 80, 5, interval ''1 hour'', 10, ''c'', now())', pg_temp.u('S1')), '22023', 'compte égal à l''établissement');

-- ============ Quota réglé par l'établissement (K, déclaré par 006) ============
SELECT pg_temp.run('api_app', pg_temp.u('K'), 'SELECT tenant_quota_set(''import_files_account'', 3, 200, ''admin-k'', ''corr-q'')');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), 'SELECT tenant_quota_set(''import_files_account'', 0, 200, ''admin-k'', ''corr-q'')', '23514', 'quota nul');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), 'SELECT tenant_quota_set(''import_mib_tenant'', 204801, 200, ''admin-k'', ''corr-q'')', '23514', 'quota au-delà de la borne');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), 'SELECT tenant_quota_set(''tenant_id'', 3, 200, ''admin-k'', ''corr-q'')', '22023', 'quota hors liste');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), 'SELECT tenant_quota_set(''import_files_account'', 4, 200, ''a b'', ''corr-q'')', '23514', 'journal refusé');
DO $$ BEGIN
  IF (SELECT import_files_account FROM tenant_policy WHERE tenant_id = pg_temp.u('K')) <> 3 THEN RAISE EXCEPTION 'ECHEC : quota changé sans journal'; END IF;
  IF (SELECT string_agg(type || ' ' || resource, ', ' ORDER BY seq) FROM audit_log WHERE tenant_id = pg_temp.u('K') AND corr = 'corr-q')
     IS DISTINCT FROM 'ROLE_CHANGE policy_import_files_account_3, ALERT_RAISED A5' THEN RAISE EXCEPTION 'ECHEC : journal du quota'; END IF;
  RAISE NOTICE 'ok   quota, événement et alerte ensemble, ou rien';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V17 SONT PASSES'; END $$;
