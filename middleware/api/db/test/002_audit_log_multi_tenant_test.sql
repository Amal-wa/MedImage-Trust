-- Tests de V2__audit_log_multi_tenant.sql, appliqué après V1__audit_log.sql et son test (qui laisse les lignes
-- seq 2 à 4 de la chaîne historique). Base JETABLE, superutilisateur ; lancé par db/test/run.sh.
-- Chaque cas négatif prouve qu'une attaque est refusée ; le script s'arrête au premier écart.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

-- Ligne valide du tenant p_tenant (même formule que AuditChain.java).
CREATE FUNCTION pg_temp.mk(p_tenant UUID, p_seq BIGINT, p_prev BYTEA) RETURNS SETOF audit_log LANGUAGE sql AS $$
  SELECT p_seq, 1700000000000 + p_seq, 'AUTH_SUCCESS', 'user-1', 'res:' || p_seq, 'SUCCESS', 'corr-1', '', p_prev,
         sha256(convert_to('MIT-LOG-v1','UTF8') || '\x00'::bytea || p_prev || convert_to(
           '{"actor":"user-1","corr":"corr-1","digest":"","resource":"res:' || p_seq
           || '","result":"SUCCESS","seq":' || p_seq || ',"ts":' || (1700000000000 + p_seq)
           || ',"type":"AUTH_SUCCESS"}', 'UTF8')),
         p_tenant
$$;

-- Exécute p_sql sous le rôle p_role, tenant de session p_tenant (NULL : non réglé), et exige le SQLState p_state.
CREATE FUNCTION pg_temp.expect_fail(p_role TEXT, p_tenant UUID, p_sql TEXT, p_state TEXT, p_label TEXT) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
    EXECUTE format('SET LOCAL ROLE %I', p_role);
    EXECUTE p_sql;
    RAISE EXCEPTION 'AUCUNE_ERREUR' USING ERRCODE = 'XX999';
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE = 'XX999' THEN
      RAISE EXCEPTION 'ECHEC DU TEST (accepté à tort) : %', p_label USING ERRCODE = 'XX998';
    ELSIF SQLSTATE <> p_state THEN
      RAISE EXCEPTION 'ECHEC DU TEST : % (SQLState % au lieu de % : %)', p_label, SQLSTATE, p_state, SQLERRM
        USING ERRCODE = 'XX998';
    END IF;
  END;
  RAISE NOTICE 'ok   refusé  [%] %', p_role, p_label;
END $$;

-- Nombre de lignes visibles sous p_role avec le tenant de session p_tenant (NULL : non réglé).
CREATE FUNCTION pg_temp.visible(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql INTO n;
  RESET ROLE;
  RETURN n;
END $$;

-- Deux tenants de test (ceux des vecteurs communs) et un tenant suspendu.
INSERT INTO tenant (id, name) VALUES ('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'tenant-a'),
                                     ('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'tenant-b');

-- ============ Migration : lignes existantes, tenants créés ============
DO $$
DECLARE d UUID := (SELECT id FROM tenant WHERE legacy_default);
BEGIN
  IF d IS NULL OR NOT (SELECT legacy_chain FROM tenant WHERE id = d) THEN
    RAISE EXCEPTION 'ECHEC : tenant par défaut absent, ou chaîne historique non marquée';
  END IF;
  IF (SELECT count(*) FROM audit_log WHERE tenant_id = d) <> 3 OR EXISTS (SELECT 1 FROM audit_log WHERE tenant_id <> d) THEN
    RAISE EXCEPTION 'ECHEC : les 3 lignes existantes doivent être rattachées au tenant par défaut';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM tenant WHERE id = '00000000-0000-0000-0000-000000000000' AND status = 'active') THEN
    RAISE EXCEPTION 'ECHEC : tenant plateforme absent';
  END IF;
  IF (SELECT attnotnull FROM pg_attribute WHERE attrelid = 'audit_log'::regclass AND attname = 'tenant_id') IS NOT TRUE
     OR (SELECT atthasdef FROM pg_attribute WHERE attrelid = 'audit_log'::regclass AND attname = 'tenant_id') THEN
    RAISE EXCEPTION 'ECHEC : tenant_id doit être non nul et sans valeur par défaut';
  END IF;
  RAISE NOTICE 'ok   migration : 3 lignes historiques au tenant par défaut, plateforme créée, tenant_id non nul';
END $$;

-- ============ RLS : ENABLE + FORCE, aucun rôle d'application avec BYPASSRLS ============
DO $$ BEGIN
  IF NOT (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'audit_log'::regclass) THEN
    RAISE EXCEPTION 'ECHEC : audit_log sans ENABLE + FORCE ROW LEVEL SECURITY';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('app_role', 'audit_maint_role', 'audit_owner', 'platform_owner')
             AND (rolbypassrls OR rolsuper)) THEN
    RAISE EXCEPTION 'ECHEC : un rôle du journal a BYPASSRLS ou SUPERUSER';
  END IF;
  RAISE NOTICE 'ok   audit_log : ENABLE + FORCE ROW LEVEL SECURITY ; aucun rôle du journal avec BYPASSRLS';
END $$;

-- ============ La chaîne historique continue (genèse à zéro, tenant par défaut) ============
BEGIN;
SELECT set_config('medimage.tenant_id', (SELECT id::text FROM tenant WHERE legacy_default), true);
SET LOCAL ROLE app_role;
INSERT INTO audit_log SELECT * FROM pg_temp.mk(medimage_current_tenant(), 5,
  (SELECT entry_hash FROM audit_log WHERE seq = 4));
DO $$ BEGIN RAISE NOTICE 'ok   chaîne historique prolongée (seq 5, tenant par défaut)'; END $$;
COMMIT;

-- ============ Vecteurs communs Java / PostgreSQL, deux tenants entrelacés ============
-- test/audit_hash_vectors_tenants.tsv : tenant, seq, ts_ms, type, actor, resource, result, corr, digest, prev, entry.
-- Relu aussi par AuditHashVectorsTest (api) et AuditChainFormatTest (core). Chaque ligne est insérée avec son
-- tenant de session : le trigger recalcule le hash et refuse (23514) toute ligne qui diffère, et exige la genèse
-- du tenant (23505) pour la première ligne de chaque chaîne.
CREATE TEMP TABLE vec (tenant UUID, seq BIGINT, ts_ms BIGINT, type TEXT, actor TEXT, resource TEXT, result TEXT,
                       corr TEXT, digest TEXT, prev_hex TEXT, entry_hex TEXT, n BIGSERIAL);
GRANT SELECT ON vec TO app_role;
\copy vec (tenant, seq, ts_ms, type, actor, resource, result, corr, digest, prev_hex, entry_hex) FROM 'test/audit_hash_vectors_tenants.tsv'
BEGIN;
SET LOCAL ROLE app_role;
DO $$ DECLARE r RECORD; BEGIN
  IF (SELECT count(DISTINCT tenant) FROM vec) <> 2 OR (SELECT count(*) FROM vec) < 6 THEN
    RAISE EXCEPTION 'ECHEC : 6 vecteurs de 2 tenants attendus';
  END IF;
  FOR r IN SELECT * FROM vec ORDER BY n LOOP
    PERFORM set_config('medimage.tenant_id', r.tenant::text, true);
    BEGIN
      INSERT INTO audit_log (tenant_id, seq, ts_ms, type, actor, resource, result, corr, digest, prev_hash, entry_hash)
        VALUES (r.tenant, r.seq, r.ts_ms, r.type, r.actor, r.resource, r.result, r.corr, r.digest,
                decode(r.prev_hex, 'hex'), decode(r.entry_hex, 'hex'));
    EXCEPTION WHEN check_violation OR unique_violation THEN
      RAISE EXCEPTION 'ECHEC : vecteur %/% refusé par PostgreSQL (%)', r.tenant, r.seq, SQLERRM;
    END;
  END LOOP;
  IF (SELECT prev_hex FROM vec WHERE seq = 1 ORDER BY n LIMIT 1) <> encode(audit_genesis((SELECT tenant FROM vec ORDER BY n LIMIT 1)), 'hex') THEN
    RAISE EXCEPTION 'ECHEC : genèse SQL différente de la genèse Java';
  END IF;
  RAISE NOTICE 'ok   % vecteurs de 2 tenants : entry_hash et genèse PostgreSQL = Java', (SELECT count(*) FROM vec);
END $$;
COMMIT;

-- ============ Isolation : tenant de session A → aucune ligne de B ; sans tenant → aucune ligne ============
DO $$ BEGIN
  IF pg_temp.visible('app_role', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
       $q$SELECT count(*) FROM audit_log WHERE tenant_id = '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e'$q$) <> 0
     OR pg_temp.visible('app_role', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'SELECT count(*) FROM audit_log') <> 3 THEN
    RAISE EXCEPTION 'ECHEC : le tenant A voit des lignes de B, ou pas ses 3 lignes';
  END IF;
  IF pg_temp.visible('app_role', NULL, 'SELECT count(*) FROM audit_log') <> 0
     OR pg_temp.visible('audit_maint_role', NULL, 'SELECT count(*) FROM audit_log') <> 0
     OR pg_temp.visible('audit_owner', NULL, 'SELECT count(*) FROM audit_log') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : lignes visibles sans tenant de session';
  END IF;
  RAISE NOTICE 'ok   tenant A : ses 3 lignes, aucune de B ; sans tenant : aucune ligne (applicatif, maintenance, propriétaire)';
END $$;
-- Réglage laissé vide par une transaction précédente (pool de connexions) : toujours aucune ligne.
SELECT set_config('medimage.tenant_id', '', false);
DO $$ BEGIN
  IF pg_temp.visible('app_role', NULL, 'SELECT count(*) FROM audit_log') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : réglage vide de session : lignes visibles';
  END IF;
  RAISE NOTICE 'ok   réglage de session vide : aucune ligne visible';
END $$;
-- Réglage mal formé : erreur (22P02), jamais une lecture.
DO $$ BEGIN
  BEGIN
    PERFORM set_config('medimage.tenant_id', 'pas-un-uuid', true);
    SET LOCAL ROLE app_role;
    PERFORM count(*) FROM audit_log;
    RAISE EXCEPTION 'ECHEC DU TEST (accepté à tort) : tenant de session mal formé' USING ERRCODE = 'XX998';
  EXCEPTION WHEN invalid_text_representation THEN
    RAISE NOTICE 'ok   refusé  [app_role] tenant de session mal formé : erreur, aucune lecture';
  END;
END $$;

-- ============ Écritures hors tenant ============
DO $$ BEGIN
  PERFORM pg_temp.expect_fail('app_role', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
    format($q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 4, %L::bytea)$q$,
           (SELECT entry_hash FROM audit_log WHERE tenant_id = '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e' AND seq = 3)),
    '42501', 'tenant de session A, ligne du tenant B (chaînée correctement)');
  PERFORM pg_temp.expect_fail('app_role', NULL,
    format($q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 4, %L::bytea)$q$,
           (SELECT entry_hash FROM audit_log WHERE tenant_id = '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04' AND seq = 3)),
    '42501', 'sans tenant de session');
  PERFORM pg_temp.expect_fail('postgres', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
    format($q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 4, %L::bytea)$q$,
           (SELECT entry_hash FROM audit_log WHERE tenant_id = '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e' AND seq = 3)),
    '42501', 'superutilisateur (hors RLS), ligne d''un autre tenant : trigger');
END $$;

-- ============ Genèse par tenant : un nouveau tenant part de sa genèse, jamais de zéro ni d'une autre ============
INSERT INTO tenant (id, name) VALUES ('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', 'tenant-c');
SELECT pg_temp.expect_fail('app_role', '5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', 1,
       decode(repeat('00', 32), 'hex'))$q$, '23505', 'nouveau tenant : genèse à zéro (chaîne historique) refusée');
SELECT pg_temp.expect_fail('app_role', '5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', 1,
       audit_genesis('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04'))$q$, '23505', 'nouveau tenant : genèse d''un autre tenant refusée');
SELECT pg_temp.expect_fail('app_role', '5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', 4,
       audit_genesis('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d'))$q$, '23505', 'nouveau tenant : seq <> 1 refusée');
SELECT pg_temp.expect_fail('app_role', '5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk('2a2a2a2a-2a2a-4a2a-8a2a-2a2a2a2a2a2a', 1,
       audit_genesis('2a2a2a2a-2a2a-4a2a-8a2a-2a2a2a2a2a2a'))$q$, '42501', 'tenant inexistant (et autre que la session)');
BEGIN;
SELECT set_config('medimage.tenant_id', '5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', true);
SET LOCAL ROLE app_role;
INSERT INTO audit_log SELECT * FROM pg_temp.mk('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', 1,
  audit_genesis('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d'));
DO $$ BEGIN RAISE NOTICE 'ok   nouveau tenant : seq 1 depuis sa genèse acceptée'; END $$;
COMMIT;

-- ============ La chaîne de A se vérifie seule (sans aucune ligne des autres tenants) ============
BEGIN;
SELECT set_config('medimage.tenant_id', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', true);
SET LOCAL ROLE audit_maint_role;
DO $$
DECLARE r RECORD; prev BYTEA := audit_genesis('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04'); expected BIGINT := 1;
BEGIN
  FOR r IN SELECT * FROM audit_log ORDER BY seq LOOP
    IF r.tenant_id <> '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04' OR r.seq <> expected OR r.prev_hash <> prev
       OR r.entry_hash <> sha256(convert_to('MIT-LOG-v1','UTF8') || '\x00'::bytea || r.prev_hash || convert_to(
            '{"actor":"' || r.actor || '","corr":"' || r.corr || '","digest":"' || r.digest || '","resource":"'
            || r.resource || '","result":"' || r.result || '","seq":' || r.seq || ',"ts":' || r.ts_ms
            || ',"type":"' || r.type || '"}', 'UTF8')) THEN
      RAISE EXCEPTION 'ECHEC : chaîne de A rompue à seq %', r.seq;
    END IF;
    prev := r.entry_hash; expected := expected + 1;
  END LOOP;
  IF expected <> 4 THEN RAISE EXCEPTION 'ECHEC : 3 lignes attendues dans la chaîne de A'; END IF;
  RAISE NOTICE 'ok   chaîne de A vérifiée seule, depuis sa genèse (rôle de maintenance, tenant A)';
END $$;
COMMIT;

-- ============ Purge par tenant ============
SELECT pg_temp.expect_fail('app_role', NULL,
  $q$SELECT audit_purge_through('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 1)$q$, '42501', 'purge appelée par le rôle applicatif');
SELECT pg_temp.expect_fail('audit_maint_role', NULL,
  $q$SELECT audit_purge_through('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 3)$q$, '22023', 'purge de la tête du tenant A');
SELECT pg_temp.expect_fail('audit_maint_role', NULL,
  $q$SELECT audit_purge_through(NULL, 1)$q$, '22023', 'purge sans tenant');
SELECT pg_temp.expect_fail('audit_maint_role', NULL,
  $q$SELECT audit_purge_through(1)$q$, '42883', 'ancienne purge globale (supprimée)');
SELECT pg_temp.expect_fail('postgres', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
  $q$DELETE FROM audit_log WHERE seq = 1$q$, '42501', 'DELETE direct par le superutilisateur, tenant réglé');
BEGIN;
SELECT set_config('medimage.tenant_id', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', true);
SET LOCAL ROLE audit_maint_role;
DO $$ DECLARE n BIGINT; BEGIN
  n := audit_purge_through('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 2);
  IF n <> 2 THEN RAISE EXCEPTION 'ECHEC : 2 lignes purgées attendues, % obtenue(s)', n; END IF;
  IF current_setting('medimage.tenant_id') <> '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e' THEN
    RAISE EXCEPTION 'ECHEC : la purge n''a pas rétabli le tenant de session de l''appelant';
  END IF;
  IF current_setting('medimage.audit_purge') <> 'off' THEN RAISE EXCEPTION 'ECHEC : drapeau de purge resté actif'; END IF;
  RAISE NOTICE 'ok   purge du préfixe de A (seq <= 2), tenant de session de l''appelant rétabli';
END $$;
COMMIT;
DO $$ BEGIN
  IF (SELECT count(*) FROM audit_log WHERE tenant_id = '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04') <> 1
     OR (SELECT count(*) FROM audit_log WHERE tenant_id = '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e') <> 3
     OR (SELECT count(*) FROM audit_log WHERE tenant_id = (SELECT id FROM tenant WHERE legacy_default)) <> 4 THEN
    RAISE EXCEPTION 'ECHEC : la purge de A a touché un autre tenant';
  END IF;
  RAISE NOTICE 'ok   purge de A sans effet sur B ni sur le tenant par défaut';
END $$;

-- ============ Registre des tenants ============
SELECT pg_temp.expect_fail('postgres', NULL,
  $q$INSERT INTO tenant (id, name, legacy_default) VALUES (gen_random_uuid(), 'second-defaut', true)$q$,
  '23505', 'un seul tenant par défaut');
SELECT pg_temp.expect_fail('postgres', NULL,
  $q$UPDATE tenant SET status = 'suspended' WHERE id = '00000000-0000-0000-0000-000000000000'$q$,
  '23514', 'la plateforme ne peut pas être suspendue');
SELECT pg_temp.expect_fail('postgres', NULL,
  $q$INSERT INTO tenant (id, name) VALUES (gen_random_uuid(), E'nom\nsur deux lignes')$q$, '23514', 'nom avec saut de ligne');
SELECT pg_temp.expect_fail('postgres', NULL,
  $q$INSERT INTO tenant (id, name, status) VALUES (gen_random_uuid(), 'tenant-x', 'ferme')$q$, '23514', 'statut hors liste');
SELECT pg_temp.expect_fail('app_role', NULL, $q$SELECT count(*) FROM tenant$q$, '42501', 'registre illisible par api');
DO $$ BEGIN
  IF (SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'tenant') <> 'platform_owner'
     OR (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'platform_owner') THEN
    RAISE EXCEPTION 'ECHEC : tenant doit appartenir à platform_owner (NOLOGIN)';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
             WHERE p.proname IN ('audit_log_check_insert', 'audit_log_guard_delete', 'audit_purge_through')
               AND r.rolname <> 'audit_owner') THEN
    RAISE EXCEPTION 'ECHEC : une fonction du journal n''appartient pas à audit_owner';
  END IF;
  RAISE NOTICE 'ok   propriétaires : tenant → platform_owner (NOLOGIN), fonctions du journal → audit_owner';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DU JOURNAL MULTI-TENANT SONT PASSES'; END $$;
