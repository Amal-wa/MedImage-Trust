-- Tests de V14__api_admin_keys_audit.sql, sur la base laissée par 005. Base JETABLE, superutilisateur ; lancé par
-- db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure ============
DO $$
DECLARE f TEXT; r TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['tenant_policy_set(text,boolean,text,text)','kek_reserve(integer,text,text)',
                           'kek_activate(integer,bytea,bytea,text,text)','signing_key_revoke(integer,text,text,text)','audit_chain_tenants()'] LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig)
                   AND pg_get_userbyid(proowner) = CASE WHEN f = 'audit_chain_tenants()' THEN 'platform_owner' ELSE 'api_owner' END
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à un propriétaire sans connexion, avec search_path fixé', f;
    END IF;
    IF NOT has_function_privilege('api_app', f, 'EXECUTE') THEN
      RAISE EXCEPTION 'ECHEC : % refusée à api_app', f;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_admin','app_role','iam_app','iam_admin','iam_account_manager','revocation_reader'] LOOP
      IF has_function_privilege(r, f, 'EXECUTE') THEN
        RAISE EXCEPTION 'ECHEC : % accordée à %', f, r;
      END IF;
    END LOOP;
  END LOOP;
  FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin'] LOOP
    IF has_table_privilege(r, 'kek_reservation', 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') THEN
      RAISE EXCEPTION 'ECHEC : réservations accessibles à %', r;
    END IF;
  END LOOP;
  IF has_any_column_privilege('api_app', 'tenant_policy', 'INSERT, UPDATE') OR has_any_column_privilege('api_app', 'kek_key', 'INSERT, UPDATE')
     OR has_any_column_privilege('api_app', 'signing_key', 'INSERT, UPDATE') OR has_sequence_privilege('api_app', 'kek_kid_seq', 'USAGE, UPDATE') THEN
    RAISE EXCEPTION 'ECHEC : api_app écrit directement une politique ou une clé';
  END IF;
  RAISE NOTICE 'ok   cinq fonctions réservées à api_app ; aucune écriture directe des politiques ni des clés';
END $$;

-- ============ Préparation : établissement K, sans clé ; L, non déclaré ============
INSERT INTO tenant (id, name) VALUES (pg_temp.u('K'), 'site-k'), (pg_temp.u('L'), 'site-l');
SELECT pg_temp.run('api_admin', pg_temp.u('K'), format('INSERT INTO tenant_issuer (tenant_id, issuer_id, label) VALUES (%L, nextval(''tenant_issuer_seq''), ''Site K'')', pg_temp.u('K')));

CREATE FUNCTION pg_temp.text_of(p_tenant TEXT, p_sql TEXT) RETURNS TEXT LANGUAGE plpgsql AS $$
DECLARE v TEXT;
BEGIN
  PERFORM set_config('medimage.tenant_id', pg_temp.u(p_tenant)::text, true);
  SET LOCAL ROLE api_app;
  EXECUTE p_sql INTO v;
  RESET ROLE;
  RETURN v;
END $$;
CREATE FUNCTION pg_temp.equal(p_label TEXT, p_expected TEXT, p_seen TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF p_seen IS DISTINCT FROM p_expected THEN
    RAISE EXCEPTION 'ECHEC : % (attendu %, vu %)', p_label, p_expected, p_seen;
  END IF;
  RAISE NOTICE 'ok   %', p_label;
END $$;
CREATE FUNCTION pg_temp.trail(p_tenant TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT coalesce(string_agg(type || ' ' || actor || ' ' || resource, ', ' ORDER BY seq), '') FROM audit_log WHERE tenant_id = pg_temp.u(p_tenant)
$$;

-- ============ Politique ============
SELECT pg_temp.equal('réglage changé', 'true', pg_temp.text_of('K', 'SELECT tenant_policy_set(''second_person_required'', true, ''admin-k'', ''corr-1'')'));
SELECT pg_temp.equal('même valeur : rien n''est écrit', 'false', pg_temp.text_of('K', 'SELECT tenant_policy_set(''second_person_required'', true, ''admin-k'', ''corr-2'')'));
SELECT pg_temp.equal('événement et alerte A5 dans la même transaction', 'ROLE_CHANGE admin-k policy_second_person_required_on, ALERT_RAISED system A5', pg_temp.trail('K'));
SELECT pg_temp.equal('un seul réglage changé', 'false true false false', (SELECT concat_ws(' ', degraded_emission_allowed::text, second_person_required::text,
  burned_in_emission_allowed::text, reject_unmarked_copies::text) FROM tenant_policy WHERE tenant_id = pg_temp.u('K')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), 'SELECT tenant_policy_set(''tenant_id'', true, ''admin-k'', ''corr-3'')', '22023',
  'réglage hors liste', 'tenant_policy_set : reglage inconnu');
SELECT pg_temp.expect_fail('api_app', NULL, 'SELECT tenant_policy_set(''second_person_required'', false, ''admin-k'', ''corr-3'')', '22023', 'politique sans tenant de session');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), 'SELECT tenant_policy_set(''second_person_required'', false, ''a b'', ''corr-3'')', '23514',
  'journal refusé : politique inchangée');
SELECT pg_temp.equal('politique inchangée après le refus du journal', 'true', (SELECT second_person_required::text FROM tenant_policy WHERE tenant_id = pg_temp.u('K')));

-- ============ Nouvelle clé et rotation ============
-- 003 a écrit des kid à la main, sans la séquence.
SELECT setval('kek_kid_seq', 1000);
SELECT pg_temp.equal('établissement non déclaré', 'non_declare', pg_temp.text_of('L', 'SELECT outcome FROM kek_reserve(NULL, ''rs'', ''corr-4'')'));
SELECT pg_temp.equal('remplacer un kid sans kid actif', 'conflit', pg_temp.text_of('K', 'SELECT outcome FROM kek_reserve(1, ''rs-k'', ''corr-4'')'));
CREATE TEMP TABLE kid (n INTEGER PRIMARY KEY, v INTEGER);
INSERT INTO kid VALUES (1, pg_temp.text_of('K', 'SELECT reserved_kid FROM kek_reserve(NULL, ''rs-k'', ''corr-5'')')::integer);
CREATE FUNCTION pg_temp.activate(p_n INTEGER) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('SELECT kek_activate(%s, %L, %L, ''rs-k'', ''corr-6'')', (SELECT v FROM kid WHERE n = p_n), pg_temp.h('w' || p_n), pg_temp.h('log' || p_n))
$$;
SELECT pg_temp.equal('kid réservé par un autre établissement', 'false', pg_temp.text_of('A', pg_temp.activate(1)));
SELECT pg_temp.equal('kid jamais réservé', 'false', pg_temp.text_of('K', format('SELECT kek_activate(65000, %L, %L, ''rs-k'', ''corr-6'')', pg_temp.h('x'), pg_temp.h('y'))));
SELECT pg_temp.equal('première clé active', 'true', pg_temp.text_of('K', pg_temp.activate(1)));
SELECT pg_temp.equal('activation rejouée', 'false', pg_temp.text_of('K', pg_temp.activate(1)));
SELECT pg_temp.equal('nouvelle clé alors qu''un kid est actif', 'conflit', pg_temp.text_of('K', 'SELECT outcome FROM kek_reserve(NULL, ''rs-k'', ''corr-7'')'));
INSERT INTO kid SELECT 2, pg_temp.text_of('K', format('SELECT reserved_kid FROM kek_reserve(%s, ''rs-k'', ''corr-7'')', v))::integer FROM kid WHERE n = 1;
INSERT INTO kid SELECT 3, pg_temp.text_of('K', format('SELECT reserved_kid FROM kek_reserve(%s, ''rs-k'', ''corr-7'')', v))::integer FROM kid WHERE n = 1;
SELECT pg_temp.equal('rotation', 'true', pg_temp.text_of('K', pg_temp.activate(2)));
SELECT pg_temp.equal('rotation concurrente, réservée avant : refusée', 'false', pg_temp.text_of('K', pg_temp.activate(3)));
SELECT pg_temp.equal('ancien kid retiré, validité finie, nouveau kid actif', 'retired:2 active:0',
  (SELECT string_agg(k.status || ':' || (SELECT count(*) FROM signing_key s WHERE s.kid = k.kid AND s.valid_to IS NOT NULL), ' ' ORDER BY k.kid)
     FROM kek_key k WHERE k.tenant_id = pg_temp.u('K')));

-- ============ Révocation ============
SELECT pg_temp.equal('kid d''un autre établissement : absent', 'absente', pg_temp.text_of('A', format('SELECT signing_key_revoke(%s, ''compromission'', ''rs-a'', ''corr-8'')', (SELECT v FROM kid WHERE n = 2))));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('K'), format('SELECT signing_key_revoke(%s, ''curiosite'', ''rs-k'', ''corr-8'')', (SELECT v FROM kid WHERE n = 2)), '23514', 'motif hors liste');
SELECT pg_temp.equal('kid actif révoqué', 'ok', pg_temp.text_of('K', format('SELECT signing_key_revoke(%s, ''compromission'', ''rs-k'', ''corr-8'')', (SELECT v FROM kid WHERE n = 2))));
SELECT pg_temp.equal('révocation rejouée', 'deja_revoquee', pg_temp.text_of('K', format('SELECT signing_key_revoke(%s, ''autre'', ''rs-k'', ''corr-9'')', (SELECT v FROM kid WHERE n = 2))));
SELECT pg_temp.equal('les deux clés du kid sont révoquées, plus aucun kid actif', '2 0', (SELECT count(*) FROM signing_key WHERE kid = (SELECT v FROM kid WHERE n = 2) AND revoked_at IS NOT NULL)
  || ' ' || (SELECT count(*) FROM kek_key WHERE tenant_id = pg_temp.u('K') AND status = 'active'));
SELECT pg_temp.equal('ancien kid révoqué aussi, sans kid actif', 'ok', pg_temp.text_of('K', format('SELECT signing_key_revoke(%s, ''autre'', ''rs-k'', ''corr-9'')', (SELECT v FROM kid WHERE n = 1))));
INSERT INTO kid VALUES (4, pg_temp.text_of('K', 'SELECT reserved_kid FROM kek_reserve(NULL, ''rs-k'', ''corr-10'')')::integer);
SELECT pg_temp.equal('nouvelle clé après une révocation', 'true', pg_temp.text_of('K', pg_temp.activate(4)));
SELECT pg_temp.equal('cinquième réservation en 24 h', 'ok', pg_temp.text_of('K', format('SELECT outcome FROM kek_reserve(%s, ''rs-k'', ''corr-11'')', (SELECT v FROM kid WHERE n = 4))));
SELECT pg_temp.equal('sixième réservation en 24 h', 'limite', pg_temp.text_of('K', format('SELECT outcome FROM kek_reserve(%s, ''rs-k'', ''corr-11'')', (SELECT v FROM kid WHERE n = 4))));
DO $$
DECLARE seen TEXT := pg_temp.trail('K'); k INTEGER[] := (SELECT array_agg(v ORDER BY n) FROM kid);
BEGIN
  IF seen NOT LIKE format('%%KEY_REGISTRY_CHANGE rs-k kek_new:%s, KEY_REGISTRY_CHANGE rs-k kek_active:%s,%%', k[1], k[1])
     OR seen NOT LIKE format('%%KEY_REGISTRY_CHANGE rs-k key_revoked:%s.compromission, KEY_REGISTRY_CHANGE rs-k key_revoked:%s.autre,%%', k[2], k[1]) THEN
    RAISE EXCEPTION 'ECHEC : journal des clés incomplet : %', seen;
  END IF;
  RAISE NOTICE 'ok   chaque réservation, activation et révocation est au journal';
END $$;
DO $$
DECLARE op TEXT;
BEGIN
  FOREACH op IN ARRAY ARRAY['UPDATE kek_reservation SET reserved_at = now()', 'DELETE FROM kek_reservation', 'TRUNCATE kek_reservation'] LOOP
    BEGIN
      EXECUTE op;
      RAISE EXCEPTION 'accepté' USING ERRCODE = 'XX999';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;
  RAISE NOTICE 'ok   réservations en ajout seul';
END $$;

-- ============ Chaînes à vérifier, lecture du journal ============
SELECT pg_temp.equal('toutes les chaînes, dont celle de la plateforme', (SELECT count(*) FROM tenant)::text, pg_temp.text_of('K', 'SELECT count(*) FROM audit_chain_tenants()'));
SELECT pg_temp.run('app_role', pg_temp.u('K'), 'SELECT 1');
DO $$ BEGIN
  IF pg_temp.visible('app_role', pg_temp.u('L'), 'SELECT count(*) FROM audit_log WHERE corr LIKE ''corr-%''') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : journal lisible par un autre tenant';
  END IF;
  IF (SELECT count(*) FROM pg_indexes WHERE indexname IN ('audit_log_by_type', 'audit_log_by_corr')) <> 2 THEN
    RAISE EXCEPTION 'ECHEC : index du journal absents';
  END IF;
  RAISE NOTICE 'ok   journal cloisonné, index par type et par corrélation';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V14 SONT PASSES'; END $$;
