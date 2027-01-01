-- Tests de V16__security_alerts.sql, sur la base laissée par 007. Base JETABLE, superutilisateur ; lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure et droits ============
DO $$
DECLARE f TEXT; r TEXT; t TEXT; allowed TEXT[];
BEGIN
  FOR f, allowed IN SELECT * FROM (VALUES
      ('security_alert_raise(uuid,text,bytea,text,integer,interval,integer,text,timestamptz)', '{}'::text[]),
      ('security_alert(text,text,text,integer,interval,integer,text,timestamptz)', ARRAY['api_app','iam_app','iam_admin']),
      ('audit_refusal_take(uuid,bytea,integer,integer,interval,timestamptz)', '{}'),
      ('audit_refusal_allowed(text,integer,integer,interval,timestamptz)', ARRAY['api_app','iam_app']),
      ('security_counter_hit(uuid,text,bytea,bytea,integer,interval,timestamptz)', '{}'),
      ('login_refused(uuid,bytea,bytea,text,text,boolean,integer,interval,integer,interval,integer,integer,integer,integer,interval,text,timestamptz)', ARRAY['iam_app']),
      ('login_succeeded(bytea,bytea,text,integer,integer,interval,text,timestamptz)', ARRAY['iam_app']),
      ('security_watch_sweep(interval,timestamptz)', ARRAY['iam_app'])) v(f, allowed) LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner) = 'api_owner'
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à api_owner, avec search_path fixé', f;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','iam_account_manager','revocation_reader','audit_maint_role'] LOOP
      IF has_function_privilege(r, f, 'EXECUTE') <> (r = ANY (allowed)) THEN
        RAISE EXCEPTION 'ECHEC : droit de % sur %', r, f;
      END IF;
    END LOOP;
  END LOOP;
  FOREACH t IN ARRAY ARRAY['security_counter','security_alert','audit_refusal_budget'] LOOP
    IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = t::regclass) THEN
      RAISE EXCEPTION 'ECHEC : % sans RLS forcée', t;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','iam_account_manager'] LOOP
      IF has_any_column_privilege(r, t, 'INSERT, UPDATE') OR has_table_privilege(r, t, 'DELETE, TRUNCATE')
         OR has_table_privilege(r, t, 'SELECT') <> (r = 'api_app' AND t = 'security_alert') THEN
        RAISE EXCEPTION 'ECHEC : droits de % sur %', r, t;
      END IF;
    END LOOP;
  END LOOP;
  IF has_column_privilege('api_owner', 'audit_log', 'resource', 'SELECT') OR has_any_column_privilege('api_owner', 'audit_log', 'INSERT, UPDATE')
     OR has_table_privilege('api_owner', 'audit_log', 'DELETE') THEN
    RAISE EXCEPTION 'ECHEC : api_owner lit plus que le numéro des entrées, ou écrit le journal sans audit_append';
  END IF;
  RAISE NOTICE 'ok   écritures par fonctions seulement ; compteurs d''alerte lisibles par api seule ; journal fermé à api_owner';
END $$;

-- ============ Une alerte par cas et par fenêtre, cloisonnée ============
INSERT INTO tenant (id, name) VALUES (pg_temp.u('S1'), 'alerte-1'), (pg_temp.u('S2'), 'alerte-2');
CREATE FUNCTION pg_temp.a5(p_case TEXT, p_at INTERVAL) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('SELECT security_alert(''A5'', %L, %L, 1, interval ''1 hour'', NULL, ''corr-1'', now() + interval %L)', p_case, p_case, p_at::text)
$$;
SELECT pg_temp.run('iam_app', pg_temp.u('S1'), pg_temp.a5('c1.mfa', '0'));
SELECT pg_temp.run('iam_admin', pg_temp.u('S1'), pg_temp.a5('c1.mfa', '59 minutes'));
SELECT pg_temp.run('iam_app', pg_temp.u('S1'), pg_temp.a5('c2.mfa', '0'));
SELECT pg_temp.run('iam_app', pg_temp.u('S2'), pg_temp.a5('c1.mfa', '0'));
SELECT pg_temp.run('iam_app', pg_temp.u('S1'), pg_temp.a5('c1.mfa', '61 minutes'));
DO $$
DECLARE seen TEXT;
BEGIN
  SELECT string_agg(l.resource || '=' || a.occurrences, ' ' ORDER BY a.seq) INTO seen
    FROM security_alert a JOIN audit_log l USING (tenant_id, seq) WHERE a.tenant_id = pg_temp.u('S1');
  IF seen IS DISTINCT FROM 'A5:c1.mfa=2 A5:c2.mfa=1 A5:c1.mfa=1' THEN RAISE EXCEPTION 'ECHEC : alertes de S1 : %', seen; END IF;
  IF pg_temp.visible('api_app', pg_temp.u('S1'), 'SELECT count(*) FROM security_alert') <> 3
     OR pg_temp.visible('api_app', pg_temp.u('S2'), 'SELECT count(*) FROM security_alert') <> 1
     OR pg_temp.visible('api_app', NULL, 'SELECT count(*) FROM security_alert') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : alertes visibles d''un autre établissement';
  END IF;
  RAISE NOTICE 'ok   une alerte par cas et par fenêtre, compteur à jour, chaque établissement ne voit que les siennes';
END $$;
SELECT pg_temp.expect_fail('iam_app', pg_temp.u('S1'), 'SELECT security_alert(''A7'', ''x'', ''x'', 1, interval ''1 hour'', NULL, ''corr-1'', now())', '23514', 'règle hors liste');
SELECT pg_temp.expect_fail('iam_app', NULL, pg_temp.a5('x', '0'), '22023', 'alerte sans tenant de session');
SELECT pg_temp.expect_fail('iam_app', pg_temp.u('S1'), pg_temp.a5('a b', '0'), '23514', 'précision hors liste blanche : rien n''est écrit');
SELECT pg_temp.expect_fail('iam_app', pg_temp.u('S1'), 'SELECT login_succeeded(NULL, NULL, NULL, 5, 5, interval ''1 hour'', ''c'', now())', '22023', 'réussite sans compte');
SELECT pg_temp.expect_fail('iam_app', pg_temp.u('S1'), 'SELECT security_watch_sweep(interval ''1 hour'', now() + interval ''1 day'')', '22023', 'entretien dans le futur');

-- ============ Règles comptées dans le journal (A2, A3, A4) ============
SELECT pg_temp.run('api_app', pg_temp.u('S2'), 'SELECT security_alert(''A4'', ''c9'', ''c9'', 4, interval ''24 hours'', NULL, ''corr-3'', now())');
SELECT pg_temp.run('api_app', pg_temp.u('S2'), 'SELECT security_alert(''A4'', ''c9'', ''c9'', 5, interval ''24 hours'', NULL, ''corr-3'', now() + interval ''23 hours'')');
DO $$
BEGIN
  IF (SELECT string_agg(l.resource || '=' || a.occurrences, ' ') FROM security_alert a JOIN audit_log l USING (tenant_id, seq)
       WHERE a.tenant_id = pg_temp.u('S2') AND a.rule = 'A4') IS DISTINCT FROM 'A4:c9=5' THEN
    RAISE EXCEPTION 'ECHEC : A4, une alerte par compte en 24 h, avec son compteur';
  END IF;
  IF to_regclass('audit_log_by_actor') IS NULL THEN RAISE EXCEPTION 'ECHEC : index par acteur absent'; END IF;
  RAISE NOTICE 'ok   A4 : une alerte par compte en 24 h, compteur à jour ; index du journal par acteur';
END $$;

-- ============ Le tenant de la session est rétabli ============
DO $$
BEGIN
  PERFORM set_config('medimage.tenant_id', pg_temp.u('S1')::text, true);
  SET LOCAL ROLE iam_app;
  PERFORM login_refused(pg_temp.u('S2'), sha256('c'), sha256('o'), 'inconnu.00', 'origine.00', true, 5, interval '5 minutes', 20, interval '1 hour', 5,
                        10, 30, 300, interval '15 minutes', 'corr-2', now());
  RESET ROLE;
  IF medimage_current_tenant() <> pg_temp.u('S1') THEN RAISE EXCEPTION 'ECHEC : tenant de session changé'; END IF;
  RAISE NOTICE 'ok   tenant de session rétabli après un refus de connexion';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V16 SONT PASSES'; END $$;
