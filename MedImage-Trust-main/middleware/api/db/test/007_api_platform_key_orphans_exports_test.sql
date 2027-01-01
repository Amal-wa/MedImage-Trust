-- Tests de V15__api_platform_key_orphans_exports.sql, sur la base laissée par 006. Base JETABLE, superutilisateur ; lancé
-- par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure et droits ============
DO $$
DECLARE r TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM pg_proc WHERE oid IN ('platform_kek_check()'::regprocedure, 'kek_exported(integer[])'::regprocedure, 'orphan_files(uuid[])'::regprocedure)
               AND NOT (prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner)
                        = CASE WHEN oid = 'orphan_files(uuid[])'::regprocedure THEN 'platform_owner' ELSE 'api_owner' END)) THEN
    RAISE EXCEPTION 'ECHEC : fonction sans SECURITY DEFINER, sans search_path fixé ou à un autre propriétaire';
  END IF;
  FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','iam_account_manager','revocation_reader','audit_maint_role'] LOOP
    IF has_function_privilege(r, 'kek_exported(integer[])', 'EXECUTE') <> (r = 'api_admin')
       OR has_function_privilege(r, 'orphan_files(uuid[])', 'EXECUTE') <> (r = 'api_app')
       OR has_function_privilege(r, 'platform_kek_check()', 'EXECUTE') THEN
      RAISE EXCEPTION 'ECHEC : droits des fonctions pour %', r;
    END IF;
    IF has_table_privilege(r, 'platform_kek', 'SELECT') <> (r IN ('api_app', 'api_admin'))
       OR has_any_column_privilege(r, 'platform_kek', 'INSERT, UPDATE') <> (r = 'api_admin')
       OR has_table_privilege(r, 'platform_kek', 'DELETE, TRUNCATE')
       OR has_column_privilege(r, 'platform_kek', 'exported_at', 'INSERT, UPDATE')
       OR has_column_privilege(r, 'kek_key', 'exported_at', 'INSERT, UPDATE') THEN
      RAISE EXCEPTION 'ECHEC : droits des tables pour %', r;
    END IF;
  END LOOP;
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'platform_kek'::regclass) THEN
    RAISE EXCEPTION 'ECHEC : platform_kek sans RLS forcée';
  END IF;
  IF has_any_column_privilege('platform_owner', 'image', 'INSERT, UPDATE') OR has_column_privilege('platform_owner', 'image', 'case_ref', 'SELECT')
     OR has_column_privilege('platform_owner', 'emission', 'recipient_id', 'SELECT') OR has_column_privilege('platform_owner', 'reception', 'copy_sha256', 'SELECT') THEN
    RAISE EXCEPTION 'ECHEC : platform_owner lit plus que file_id';
  END IF;
  RAISE NOTICE 'ok   dates d''export écrites par la fonction seule ; orphelins réservés à api_app ; platform_owner ne lit que file_id';
END $$;

-- ============ Clé de la plateforme ============
\set plateforme '00000000-0000-0000-0000-000000000000'
SELECT pg_temp.run('api_admin', :'plateforme', format('INSERT INTO platform_kek (kid, public_key) VALUES (60001, %L)', pg_temp.h('pf1')));
SELECT pg_temp.expect_fail('api_admin', :'plateforme', format('INSERT INTO platform_kek (kid, public_key) VALUES (60002, %L)', pg_temp.h('pf2')), '23505',
  'deuxième clé active');
SELECT pg_temp.run('api_admin', :'plateforme', format('UPDATE platform_kek SET status = ''retired'', retired_at = now() WHERE status = ''active'';
  INSERT INTO platform_kek (kid, public_key) VALUES (60002, %L)', pg_temp.h('pf2')));
SELECT pg_temp.expect_fail('api_admin', pg_temp.u('A'), format('INSERT INTO platform_kek (kid, public_key) VALUES (60003, %L)', pg_temp.h('pf3')), '42501',
  'clé de la plateforme créée dans la session d''un établissement');
SELECT pg_temp.expect_fail('api_admin', :'plateforme', format('INSERT INTO platform_kek (kid, public_key) SELECT kid, %L FROM (SELECT %s) k(kid)', pg_temp.h('pf4'),
  (SELECT min(kid) FROM kek_key)), '23505', 'kid d''un établissement', 'platform_kek : kid d''un etablissement');
SELECT pg_temp.expect_fail('api_admin', :'plateforme', 'UPDATE platform_kek SET status = ''active'', retired_at = NULL WHERE kid = 60001', '42501',
  'clé retirée remise en service', 'platform_kek : une cle ne peut qu''etre retiree');
SELECT pg_temp.expect_fail('api_admin', :'plateforme', 'UPDATE platform_kek SET public_key = sha256(public_key)', '42501', 'clé publique remplacée');
SELECT pg_temp.expect_fail('api_app', :'plateforme', format('INSERT INTO platform_kek (kid, public_key) VALUES (60004, %L)', pg_temp.h('pf5')), '42501',
  'clé de la plateforme créée par api');
DO $$
DECLARE op TEXT;
BEGIN
  FOREACH op IN ARRAY ARRAY['DELETE FROM platform_kek', 'TRUNCATE platform_kek'] LOOP
    BEGIN
      EXECUTE op;
      RAISE EXCEPTION 'accepté' USING ERRCODE = 'XX999';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;
  IF pg_temp.visible('api_app', pg_temp.u('A'), 'SELECT count(*) FROM platform_kek') <> 2 THEN
    RAISE EXCEPTION 'ECHEC : clé de la plateforme invisible d''une chaîne sans clé';
  END IF;
  RAISE NOTICE 'ok   clé de la plateforme jamais supprimée, lisible depuis chaque établissement';
END $$;

-- ============ Dates d'export ============
DO $$
DECLARE k INTEGER[] := (SELECT array_agg(kid ORDER BY kid) FROM (SELECT DISTINCT ON (tenant_id) kid FROM kek_key ORDER BY tenant_id, kid) x);
BEGIN
  IF cardinality(k) < 2 THEN
    RAISE EXCEPTION 'ECHEC : deux établissements attendus';
  END IF;
  PERFORM pg_temp.run('api_admin', '00000000-0000-0000-0000-000000000000', format('SELECT kek_exported(%L::integer[])', k || 60002));
  IF (SELECT count(*) FROM kek_key WHERE exported_at IS NOT NULL) <> cardinality(k)
     OR (SELECT string_agg(kid || ':' || (exported_at IS NOT NULL), ' ' ORDER BY kid) FROM platform_kek) <> '60001:false 60002:true' THEN
    RAISE EXCEPTION 'ECHEC : dates d''export';
  END IF;
  RAISE NOTICE 'ok   export daté pour plusieurs établissements et la plateforme, pour ces kid seulement';
END $$;
SELECT pg_temp.expect_fail('api_admin', :'plateforme', 'SELECT kek_exported(ARRAY[60001, 64999])', '22023', 'export d''un kid inconnu : tout est refusé',
  'kek_exported : kid inconnu ou repete');
SELECT pg_temp.expect_fail('api_admin', :'plateforme', 'SELECT kek_exported(NULL)', '22023', 'export sans kid');
SELECT pg_temp.expect_fail('api_app', :'plateforme', 'SELECT kek_exported(ARRAY[60001])', '42501', 'export daté par api');

-- ============ Fichiers orphelins ============
DO $$
DECLARE
  used UUID[] := ARRAY(SELECT file_id FROM image UNION ALL SELECT file_id FROM emission UNION ALL SELECT file_id FROM reception);
  n    BIGINT;
BEGIN
  IF (SELECT count(*) FROM image) = 0 OR (SELECT count(*) FROM emission) = 0 OR (SELECT count(*) FROM reception) = 0 THEN
    RAISE EXCEPTION 'ECHEC : une image, une émission et une réception attendues';
  END IF;
  n := pg_temp.visible('api_app', '00000000-0000-0000-0000-000000000000', format('SELECT count(*) FROM orphan_files(%L::uuid[])', used));
  IF n <> 0 THEN
    RAISE EXCEPTION 'ECHEC : % fichiers désignés dits orphelins', n;
  END IF;
  n := pg_temp.visible('api_app', '00000000-0000-0000-0000-000000000000', format('SELECT count(*) FROM orphan_files(%L::uuid[]) f WHERE f = %L', used || pg_temp.u('orphelin'), pg_temp.u('orphelin')));
  IF n <> 1 OR pg_temp.visible('api_app', pg_temp.u('A'), 'SELECT count(*) FROM orphan_files(''{}'')') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : orphelin non trouvé';
  END IF;
  RAISE NOTICE 'ok   orphelins : fichiers d''images, d''émissions et de réceptions de tous les établissements reconnus';
END $$;
SELECT pg_temp.expect_fail('api_admin', :'plateforme', 'SELECT orphan_files(''{}'')', '42501', 'recherche d''orphelins par l''outil');

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V15 SONT PASSES'; END $$;
