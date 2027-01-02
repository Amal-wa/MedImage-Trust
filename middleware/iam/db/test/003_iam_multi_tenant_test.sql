-- Tests de V5__iam_multi_tenant.sql. À lancer par db/test/run.sh, après V1 et V2 (api), V3, V4 et leurs tests,
-- puis V5__iam_multi_tenant.sql (Flyway), sur une base JETABLE, en superutilisateur.
-- Chaque cas négatif prouve qu'une opération interdite est refusée, et pour la bonne raison (SQLState attendu).
\set ON_ERROR_STOP on
SET client_min_messages = notice;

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

-- Résultat (bigint) d'une requête brute sous p_role, tenant de session p_tenant (NULL : non réglé).
CREATE FUNCTION pg_temp.q(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql INTO n;
  RESET ROLE;
  PERFORM set_config('medimage.tenant_id', '', true);
  RETURN n;
END $$;

CREATE FUNCTION pg_temp.phc() RETURNS TEXT LANGUAGE sql AS $$
  SELECT '$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
$$;

-- ============ Migration : lignes existantes ============
DO $$
DECLARE d UUID := (SELECT id FROM tenant WHERE legacy_default);
BEGIN
  IF (SELECT count(*) FROM account) = 0 OR EXISTS (SELECT 1 FROM account WHERE tenant_id <> d)
     OR EXISTS (SELECT 1 FROM recovery_code WHERE tenant_id <> d)
     OR (SELECT count(*) FROM revoked_token) = 0 OR EXISTS (SELECT 1 FROM revoked_token WHERE tenant_id <> d) THEN
    RAISE EXCEPTION 'ECHEC : comptes, codes de secours et révocations existants doivent aller au tenant par défaut';
  END IF;
  IF (SELECT count(*) FROM login_throttle) = 0
     OR EXISTS (SELECT 1 FROM login_throttle WHERE tenant_id <> '00000000-0000-0000-0000-000000000000') THEN
    RAISE EXCEPTION 'ECHEC : les compteurs existants doivent aller à la plateforme';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attname = 'tenant_id' AND (atthasdef OR NOT attnotnull)
               AND attrelid IN ('account'::regclass, 'recovery_code'::regclass, 'revoked_token'::regclass,
                                'login_throttle'::regclass)) THEN
    RAISE EXCEPTION 'ECHEC : tenant_id doit être non nul et sans valeur par défaut';
  END IF;
  RAISE NOTICE 'ok   migration : comptes, codes, révocations au tenant par défaut ; compteurs à la plateforme';
END $$;

-- ============ RLS : ENABLE + FORCE ; aucun rôle d'application avec BYPASSRLS ============
DO $$ BEGIN
  IF (SELECT count(*) FROM pg_class WHERE relrowsecurity AND relforcerowsecurity
        AND oid IN ('account'::regclass, 'recovery_code'::regclass, 'revoked_token'::regclass,
                    'login_throttle'::regclass, 'audit_log'::regclass)) <> 5 THEN
    RAISE EXCEPTION 'ECHEC : une table à tenant_id sans ENABLE + FORCE ROW LEVEL SECURITY';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
             WHERE a.attname = 'tenant_id' AND c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
               AND NOT (c.relrowsecurity AND c.relforcerowsecurity)) THEN
    RAISE EXCEPTION 'ECHEC : table à tenant_id sans RLS forcée';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('iam_app', 'iam_admin', 'revocation_reader', 'iam_owner',
             'app_role', 'audit_maint_role', 'audit_owner', 'platform_owner') AND (rolbypassrls OR rolsuper)) THEN
    RAISE EXCEPTION 'ECHEC : un rôle d''application a BYPASSRLS ou SUPERUSER';
  END IF;
  RAISE NOTICE 'ok   toute table à tenant_id : ENABLE + FORCE ROW LEVEL SECURITY ; aucun rôle avec BYPASSRLS';
END $$;

-- ============ Deux tenants ; même identifiant de compte dans les deux ============
INSERT INTO tenant (id, name) VALUES ('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'tenant-a'),
                                     ('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'tenant-b');
BEGIN;
SET LOCAL ROLE iam_admin;
SELECT set_config('medimage.tenant_id', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', true);
INSERT INTO account (id, tenant_id, login, password_phc, roles, etab)
  VALUES ('a0000000-0000-4000-8000-00000000000a', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'dr.meme', pg_temp.phc(),
          ARRAY['clinicien'], 'A');
INSERT INTO recovery_code (account_id, tenant_id, code_phc)
  VALUES ('a0000000-0000-4000-8000-00000000000a', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', pg_temp.phc());
SELECT set_config('medimage.tenant_id', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', true);
INSERT INTO account (id, tenant_id, login, password_phc, roles, etab)
  VALUES ('b0000000-0000-4000-8000-00000000000b', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'dr.meme', pg_temp.phc(),
          ARRAY['clinicien'], 'B');
DO $$ BEGIN RAISE NOTICE 'ok   même identifiant de compte (dr.meme) dans deux tenants'; END $$;
COMMIT;
SELECT pg_temp.expect_fail('iam_admin', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
  $q$INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (gen_random_uuid(),
     '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'dr.meme', pg_temp.phc(), ARRAY['clinicien'], 'A')$q$,
  '23505', 'identifiant en double dans le même tenant');
SELECT pg_temp.expect_fail('iam_admin', '00000000-0000-0000-0000-000000000000',
  $q$INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (gen_random_uuid(),
     '00000000-0000-0000-0000-000000000000', 'compte-plateforme', pg_temp.phc(), ARRAY['clinicien'], 'P')$q$,
  '23514', 'compte dans le tenant plateforme');
SELECT pg_temp.expect_fail('iam_admin', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
  $q$INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (gen_random_uuid(),
     '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'intrus', pg_temp.phc(), ARRAY['clinicien'], 'B')$q$,
  '42501', 'tenant de session A, compte créé dans B');
SELECT pg_temp.expect_fail('iam_admin', NULL,
  $q$INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (gen_random_uuid(),
     '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'sans-tenant', pg_temp.phc(), ARRAY['clinicien'], 'A')$q$,
  '42501', 'création de compte sans tenant de session');
SELECT pg_temp.expect_fail('iam_admin', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e',
  $q$INSERT INTO recovery_code (account_id, tenant_id, code_phc)
     VALUES ('a0000000-0000-4000-8000-00000000000a', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', pg_temp.phc())$q$,
  '23503', 'code de secours de B rattaché à un compte de A');
SELECT pg_temp.expect_fail('iam_admin', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
  $q$UPDATE account SET tenant_id = '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e' WHERE login = 'dr.meme'$q$,
  '42501', 'changement de tenant d''un compte (colonne non modifiable)');

-- ============ Requête SQL brute, tenant de session A : aucune ligne de B ============
DO $$ BEGIN
  IF pg_temp.q('iam_app', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
       $q$SELECT count(*) FROM account WHERE tenant_id <> '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04'$q$) <> 0
     OR pg_temp.q('iam_app', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'SELECT count(*) FROM account') <> 1
     OR pg_temp.q('iam_app', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
       $q$SELECT count(*) FROM account WHERE id = 'b0000000-0000-4000-8000-00000000000b'$q$) <> 0
     OR pg_temp.q('iam_app', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'SELECT count(*) FROM recovery_code') <> 0
     OR pg_temp.q('iam_app', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'SELECT count(*) FROM recovery_code') <> 1
     OR pg_temp.q('iam_app', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'SELECT count(*) FROM login_throttle') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : le tenant A voit des lignes d''un autre tenant, ou pas les siennes';
  END IF;
  RAISE NOTICE 'ok   requête brute en tenant A : son compte et son code, aucune ligne de B ni de la plateforme';
END $$;

-- ============ Sans tenant de session : aucune ligne visible ============
DO $$
DECLARE r TEXT; t TEXT;
BEGIN
  FOREACH r IN ARRAY ARRAY['iam_app', 'iam_admin', 'iam_owner'] LOOP
    FOREACH t IN ARRAY ARRAY['account', 'recovery_code', 'revoked_token', 'login_throttle'] LOOP
      IF has_table_privilege(r, t, 'SELECT') AND pg_temp.q(r, NULL, format('SELECT count(*) FROM %I', t)) <> 0 THEN
        RAISE EXCEPTION 'ECHEC : % voit des lignes de % sans tenant de session', r, t;
      END IF;
    END LOOP;
  END LOOP;
  IF pg_temp.q('revocation_reader', NULL, 'SELECT count(*) FROM revoked_token') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : api voit des révocations sans tenant de session';
  END IF;
  IF NOT has_table_privilege('iam_admin', 'account', 'SELECT') OR NOT has_table_privilege('iam_owner', 'revoked_token', 'SELECT') THEN
    RAISE EXCEPTION 'ECHEC : contrôle sans objet (droit SELECT attendu)';
  END IF;
  RAISE NOTICE 'ok   sans tenant de session : aucune ligne (iam_app, iam_admin, iam_owner, revocation_reader)';
END $$;

-- ============ Révocation : celle de A n'affecte pas B ============
BEGIN;
SET LOCAL ROLE iam_app;
SELECT set_config('medimage.tenant_id', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', true);
INSERT INTO revoked_token (tenant_id, jti, expires_at)
  VALUES ('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'jti-commun-000000000001', now() + interval '10 minutes');
COMMIT;
DO $$ BEGIN
  IF pg_temp.q('revocation_reader', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e',
       $q$SELECT count(*) FROM revoked_token WHERE jti = 'jti-commun-000000000001'$q$) <> 0
     OR pg_temp.q('revocation_reader', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
       $q$SELECT count(*) FROM revoked_token WHERE jti = 'jti-commun-000000000001'$q$) <> 1 THEN
    RAISE EXCEPTION 'ECHEC : la révocation de A est visible depuis B, ou invisible depuis A';
  END IF;
  RAISE NOTICE 'ok   jti révoqué dans A : révoqué pour A, inconnu pour B';
END $$;
BEGIN;
SET LOCAL ROLE iam_app;
SELECT set_config('medimage.tenant_id', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', true);
DO $$ DECLARE n INTEGER; BEGIN
  INSERT INTO revoked_token (tenant_id, jti, expires_at)
    VALUES ('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'jti-commun-000000000001', now() + interval '10 minutes')
    ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION 'ECHEC : usage unique de B bloqué par un jti de A'; END IF;
  RAISE NOTICE 'ok   usage unique par tenant : le même jti s''inscrit dans B après A';
END $$;
COMMIT;
SELECT pg_temp.expect_fail('iam_app', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
  $q$INSERT INTO revoked_token (tenant_id, jti, expires_at)
     VALUES ('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'jti-pour-b-00000000002', now())$q$,
  '42501', 'tenant de session A, révocation inscrite dans B');
SELECT pg_temp.expect_fail('revocation_reader', '6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04',
  $q$INSERT INTO revoked_token (tenant_id, jti, expires_at)
     VALUES ('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'jti-par-api-0000000003', now())$q$,
  '42501', 'inscription d''un jti par api');

-- ============ Comptes antérieurs au multi-tenant : toujours là, dans le tenant par défaut ============
DO $$ BEGIN
  IF pg_temp.q('iam_app', (SELECT id FROM tenant WHERE legacy_default),
       $q$SELECT count(*) FROM account WHERE login = 'compte-a'$q$) <> 1 THEN
    RAISE EXCEPTION 'ECHEC : compte antérieur au multi-tenant introuvable dans le tenant par défaut';
  END IF;
  RAISE NOTICE 'ok   compte antérieur au multi-tenant trouvé dans le tenant par défaut (le tid par défaut devient ce tenant)';
END $$;

-- ============ Purge : tous les tenants, tenant de session de l'appelant rétabli ============
INSERT INTO revoked_token (tenant_id, jti, expires_at) VALUES
  ('6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04', 'expire-a-0000000000001', now() - interval '2 hours'),
  ('0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', 'expire-b-0000000000001', now() - interval '2 hours');
INSERT INTO login_throttle (tenant_id, key_hash, scope, failed_count, window_start)
  VALUES ('00000000-0000-0000-0000-000000000000', sha256('IP:inactif-mt'::bytea), 'IP', 1, now() - interval '3 hours');
BEGIN;
SET LOCAL ROLE iam_app;
SELECT set_config('medimage.tenant_id', '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e', true);
DO $$ DECLARE n BIGINT; BEGIN
  n := iam_purge_expired();
  IF n < 3 THEN RAISE EXCEPTION 'ECHEC : au moins 3 entrées purgées attendues (A, B, plateforme), % obtenue(s)', n; END IF;
  IF current_setting('medimage.tenant_id') <> '0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e' THEN
    RAISE EXCEPTION 'ECHEC : la purge n''a pas rétabli le tenant de session';
  END IF;
  RAISE NOTICE 'ok   purge de tous les tenants (% entrées), tenant de session rétabli', n;
END $$;
COMMIT;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM revoked_token WHERE jti IN ('expire-a-0000000000001', 'expire-b-0000000000001'))
     OR EXISTS (SELECT 1 FROM login_throttle WHERE key_hash = sha256('IP:inactif-mt'::bytea))
     OR (SELECT count(*) FROM revoked_token WHERE jti = 'jti-commun-000000000001') <> 2 THEN
    RAISE EXCEPTION 'ECHEC : purge incomplète ou excessive';
  END IF;
  RAISE NOTICE 'ok   révocations expirées de A et B et compteur inactif purgés ; révocations valides gardées';
END $$;

-- ============ Registre : droits d'iam ============
SELECT pg_temp.expect_fail('iam_app', NULL,
  $q$INSERT INTO tenant (id, name) VALUES (gen_random_uuid(), 'tenant-par-iam')$q$, '42501', 'création de tenant par iam');
SELECT pg_temp.expect_fail('iam_admin', NULL,
  $q$UPDATE tenant SET id = gen_random_uuid() WHERE name = 'tenant-b'$q$, '42501', 'changement d''identifiant de tenant');
SELECT pg_temp.expect_fail('iam_admin', NULL,
  $q$INSERT INTO tenant (id, name, legacy_default) VALUES (gen_random_uuid(), 'faux-defaut', false)$q$,
  '42501', 'marque de migration posée par l''outil');
SELECT pg_temp.expect_fail('revocation_reader', NULL, $q$SELECT count(*) FROM tenant$q$, '42501', 'registre lu par api');
BEGIN;
SET LOCAL ROLE iam_admin;
INSERT INTO tenant (id, name) VALUES ('5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d', 'tenant-c');
UPDATE tenant SET status = 'suspended' WHERE id = '5d9a7c3b-2e4f-4a6b-9c8d-1e2f3a4b5c6d';
DO $$ BEGIN RAISE NOTICE 'ok   l''outil d''administration crée un tenant et le suspend'; END $$;
COMMIT;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS D''IAM MULTI-TENANT SONT PASSES'; END $$;
