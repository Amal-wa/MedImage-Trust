-- Tests de V20__operational_alerts.sql (SEC-K05, SEC-R04), sur la base laissée par 011. Base JETABLE, superutilisateur ;
-- lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Fonctions remplacées : mêmes propriétaire, droits et protections ============
DO $$
DECLARE f TEXT; r TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['kek_activate(integer,bytea,bytea,text,text)', 'signing_key_revoke(integer,text,text,text)'] LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner) = 'api_owner'
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à api_owner, avec search_path fixé', f;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','iam_account_manager','revocation_reader'] LOOP
      IF has_function_privilege(r, f, 'EXECUTE') <> (r = 'api_app') THEN RAISE EXCEPTION 'ECHEC : droit de % sur %', r, f; END IF;
    END LOOP;
  END LOOP;
  RAISE NOTICE 'ok   SEC-K05 fonctions du registre : droits inchangés';
END $$;

-- ============ SEC-K05 : chaque changement du registre lève son alerte, dans la même transaction ============
INSERT INTO tenant (id, name) VALUES (pg_temp.u('R19'), 'site-r19');
INSERT INTO tenant_issuer (tenant_id, issuer_id, label) VALUES (pg_temp.u('R19'), 1901, 'R19');
DO $$
DECLARE v_kid INTEGER; v_outcome TEXT; v_trail TEXT;
BEGIN
  PERFORM set_config('medimage.tenant_id', pg_temp.u('R19')::text, true);
  SET LOCAL ROLE api_app;
  SELECT outcome, reserved_kid INTO v_outcome, v_kid FROM kek_reserve(NULL, 'resp-19', 'corr-19');
  IF v_outcome <> 'ok' OR NOT kek_activate(v_kid, pg_temp.h('r19-w'), pg_temp.h('r19-a'), 'resp-19', 'corr-19') THEN
    RAISE EXCEPTION 'ECHEC : clé non créée';
  END IF;
  IF kek_activate(v_kid, pg_temp.h('r19-w'), pg_temp.h('r19-a'), 'resp-19', 'corr-19-bis') THEN RAISE EXCEPTION 'ECHEC : kid activé deux fois'; END IF;
  IF signing_key_revoke(v_kid, 'compromission', 'resp-19', 'corr-19-r') <> 'ok'
     OR signing_key_revoke(v_kid, 'compromission', 'resp-19', 'corr-19-bis') <> 'deja_revoquee' THEN
    RAISE EXCEPTION 'ECHEC : révocation';
  END IF;
  RESET ROLE;
  SELECT string_agg(actor || ' ' || type || ' ' || replace(resource, v_kid::text, 'K'), ', ' ORDER BY seq) INTO v_trail
    FROM audit_log WHERE tenant_id = pg_temp.u('R19');
  IF v_trail IS DISTINCT FROM 'resp-19 KEY_REGISTRY_CHANGE kek_new:K, resp-19 KEY_REGISTRY_CHANGE kek_active:K, '
     || 'system ALERT_RAISED A5:kek_active.K, resp-19 KEY_REGISTRY_CHANGE key_revoked:K.compromission, '
     || 'system ALERT_RAISED A5:key_revoked.K' THEN
    RAISE EXCEPTION 'ECHEC : journal du registre : %', v_trail;
  END IF;
  RAISE NOTICE 'ok   SEC-K05 activation et révocation : une alerte chacune ; changement refusé : aucune';
END $$;

-- ============ SEC-R04 : alertes d'exploitation, une par cas et par fenêtre, chaîne de la plateforme ============
CREATE FUNCTION pg_temp.operational(p_role TEXT, p_rule TEXT, p_at INTERVAL) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('medimage.tenant_id', '00000000-0000-0000-0000-000000000000', true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  PERFORM security_alert(p_rule, 'cas-19', 'cas.19', 1, interval '1 hour', NULL, 'corr-19', now() + p_at);
  RESET ROLE;
END $$;
DO $$
DECLARE r TEXT;
BEGIN
  FOREACH r IN ARRAY ARRAY['REJECTIONS_SURGE', 'SERVER_ERRORS', 'QUEUE_SATURATED'] LOOP
    PERFORM pg_temp.operational('api_app', r, '0');
    PERFORM pg_temp.operational('iam_app', r, '1 minute');
    PERFORM pg_temp.operational('api_app', r, '61 minutes');
    IF (SELECT string_agg(a.occurrences::text, ',' ORDER BY a.seq) FROM security_alert a JOIN audit_log l
          ON l.tenant_id = a.tenant_id AND l.seq = a.seq WHERE a.rule = r AND l.resource = r || ':cas.19'
           AND a.tenant_id = '00000000-0000-0000-0000-000000000000') IS DISTINCT FROM '2,1' THEN
      RAISE EXCEPTION 'ECHEC : %', r;
    END IF;
  END LOOP;
  RAISE NOTICE 'ok   SEC-R04 rejets, erreurs, file : api et iam comptent ensemble, une alerte par heure';
END $$;
SELECT pg_temp.expect_fail('api_app', '00000000-0000-0000-0000-000000000000',
  'SELECT security_alert(''INCONNUE'', ''x'', ''x'', 1, interval ''1 hour'', NULL, ''c'', now())', '23514', 'règle hors liste');

DO $$ BEGIN
  PERFORM set_config('medimage.tenant_id', '00000000-0000-0000-0000-000000000000', true);
  PERFORM audit_append('00000000-0000-0000-0000-000000000000', 'RESTORE_TESTED', 'cli:test', 'restore', 'SUCCESS', 'none');
  RAISE NOTICE 'ok   SEC-R04 essai de restauration inscrit au journal';
END $$;

-- ============ SEC-R04 : réponses 5xx et file de traitement, comptées en base par fonctions seulement ============
DO $$
DECLARE f TEXT; r TEXT; v_owner TEXT; allowed TEXT[];
BEGIN
  FOR f, v_owner, allowed IN SELECT * FROM (VALUES
      ('server_error_add(text,interval,timestamptz)', 'api_owner', ARRAY['api_app','iam_app']),
      ('server_error_count(text,interval,timestamptz)', 'api_owner', ARRAY['api_app','iam_app']),
      ('processing_jobs_waiting(interval,timestamptz)', 'platform_owner', ARRAY['api_app'])) v(f, o, a) LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner) = v_owner
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à %, avec search_path fixé', f, v_owner;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','iam_account_manager','revocation_reader'] LOOP
      IF has_function_privilege(r, f, 'EXECUTE') <> (r = ANY (allowed)) THEN RAISE EXCEPTION 'ECHEC : droit de % sur %', r, f; END IF;
    END LOOP;
  END LOOP;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'server_error_minute'::regclass) THEN
    RAISE EXCEPTION 'ECHEC : server_error_minute sans RLS forcée';
  END IF;
  FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin'] LOOP
    IF has_table_privilege(r, 'server_error_minute', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') THEN
      RAISE EXCEPTION 'ECHEC : server_error_minute accessible à %', r;
    END IF;
  END LOOP;
  IF has_column_privilege('platform_owner', 'processing_job', 'subject', 'SELECT') OR has_column_privilege('platform_owner', 'processing_job', 'target_id', 'SELECT') THEN
    RAISE EXCEPTION 'ECHEC : platform_owner lit plus que l''état et les dates d''un traitement';
  END IF;
  RAISE NOTICE 'ok   SEC-R04 décomptes lus et écrits par fonctions seulement';
END $$;

DO $$
DECLARE t0 CONSTANT TIMESTAMPTZ := '2026-12-01 10:00:30+00'; v TEXT;
BEGIN
  SET LOCAL ROLE api_app;
  PERFORM server_error_add('api', interval '1 hour', t0);
  PERFORM server_error_add('api', interval '1 hour', t0 + interval '20 seconds');
  PERFORM server_error_add('api', interval '1 hour', t0 + interval '4 minutes');
  SET LOCAL ROLE iam_app;
  PERFORM server_error_add('iam', interval '1 hour', t0);
  v := concat_ws(',', server_error_count('api', interval '5 minutes', t0 + interval '5 minutes 29 seconds'),
                 server_error_count('api', interval '5 minutes', t0 + interval '5 minutes 30 seconds'),
                 server_error_count('api', interval '5 minutes', t0 + interval '10 minutes'),
                 server_error_count('iam', interval '5 minutes', t0));
  PERFORM server_error_add('iam', interval '1 hour', t0 + interval '2 hours');
  RESET ROLE;
  IF v <> '3,1,0,1' THEN RAISE EXCEPTION 'ECHEC : réponses 5xx comptées %', v; END IF;
  IF (SELECT string_agg(application || errors, ',' ORDER BY application, minute) FROM server_error_minute) <> 'api2,api1,iam1' THEN
    RAISE EXCEPTION 'ECHEC : minutes gardées';
  END IF;
  RAISE NOTICE 'ok   SEC-R04 réponses 5xx par application et par minute, anciennes minutes retirées';
END $$;
SELECT pg_temp.expect_fail('api_app', NULL, 'SELECT server_error_add(''autre'', interval ''1 hour'', now())', '23514', 'application hors liste');
SELECT pg_temp.expect_fail('api_app', NULL, 'SELECT server_error_add(''api'', NULL, now())', '22023', 'durée absente');

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V20 SONT PASSES'; END $$;
