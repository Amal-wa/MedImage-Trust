-- Tests de V11__iam_account_api.sql. À lancer par db/test/run.sh, après les migrations précédentes et leurs tests, sur une
-- base JETABLE, en superutilisateur.
-- Chaque cas négatif prouve qu'une opération interdite est refusée, et pour la bonne raison (SQLState attendu).
\set ON_ERROR_STOP on
SET client_min_messages = notice;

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

-- Nombre de lignes touchées (ou lues) par p_sql sous p_role ; l'effet est gardé.
CREATE FUNCTION pg_temp.n(p_role TEXT, p_tenant UUID, p_sql TEXT, p_expected BIGINT, p_label TEXT) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql;
  GET DIAGNOSTICS n = ROW_COUNT;
  RESET ROLE;
  PERFORM set_config('medimage.tenant_id', '', true);
  IF n <> p_expected THEN
    RAISE EXCEPTION 'ECHEC DU TEST : % (% ligne(s) au lieu de %)', p_label, n, p_expected;
  END IF;
  RAISE NOTICE 'ok   admis   [%] %', p_role, p_label;
END $$;

CREATE FUNCTION pg_temp.phc() RETURNS TEXT LANGUAGE sql AS $$
  SELECT '$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
$$;

INSERT INTO tenant (id, name) VALUES ('a1111111-1111-4111-8111-111111111111', 'comptes-a'),
                                     ('b2222222-2222-4222-8222-222222222222', 'comptes-b');
INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES
  ('a1000000-0000-4000-8000-000000000001', 'a1111111-1111-4111-8111-111111111111', 'v11-admin', pg_temp.phc(), '{administrateur}', 'H1'),
  ('b1000000-0000-4000-8000-000000000001', 'b2222222-2222-4222-8222-222222222222', 'v11-admin', pg_temp.phc(), '{administrateur}', 'H2');

\set A '''a1111111-1111-4111-8111-111111111111'''
\set B '''b2222222-2222-4222-8222-222222222222'''

-- ============ Création d'un compte à activer ============
SELECT pg_temp.n('iam_account_manager', :A, $$INSERT INTO account (id, tenant_id, login, roles, etab)
  VALUES ('a1000000-0000-4000-8000-000000000002', 'a1111111-1111-4111-8111-111111111111', 'v11-clin', '{clinicien}', 'H1')$$,
  1, 'compte sans mot de passe');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$INSERT INTO account (id, tenant_id, login, password_phc, roles, etab)
  VALUES (gen_random_uuid(), 'a1111111-1111-4111-8111-111111111111', 'v11-mdp', 'x', '{clinicien}', 'H1')$$,
  '42501', 'choisir un mot de passe à la création');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET password_phc = NULL$$, '42501', 'changer un mot de passe');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$SELECT password_phc FROM account$$, '42501', 'lire un mot de passe');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$SELECT totp_secret_enc FROM account$$, '42501', 'lire un secret TOTP');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$SELECT code_phc FROM recovery_code$$, '42501', 'lire un code de secours');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$DELETE FROM account$$, '42501', 'supprimer un compte');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET etab = 'H9'$$, '42501', 'changer une unité');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET login = 'autre-nom'$$, '42501', 'changer un identifiant');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$INSERT INTO account (id, tenant_id, login, roles, etab)
  VALUES (gen_random_uuid(), 'b2222222-2222-4222-8222-222222222222', 'v11-intrus', '{clinicien}', 'H2')$$,
  '42501', 'compte dans un autre tenant');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$INSERT INTO account (id, tenant_id, login, roles, etab)
  VALUES (gen_random_uuid(), 'a1111111-1111-4111-8111-111111111111', 'v11-clin', '{clinicien}', 'H1')$$,
  '23505', 'identifiant déjà pris');
SELECT pg_temp.n('iam_account_manager', :B, $$SELECT id FROM account$$, 1, 'autre tenant : comptes invisibles');
SELECT pg_temp.n('iam_account_manager', NULL, $$SELECT id FROM account$$, 0, 'sans tenant : aucun compte');
SELECT pg_temp.expect_fail('iam_app', :A, $$INSERT INTO account (id, tenant_id, login, roles, etab)
  VALUES (gen_random_uuid(), 'a1111111-1111-4111-8111-111111111111', 'v11-app', '{clinicien}', 'H1')$$,
  '42501', 'iam_app ne crée pas de compte');

-- ============ Contraintes de account ============
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET roles = '{administrateur,clinicien}' WHERE login = 'v11-clin'$$,
  '23514', 'administrateur et clinicien');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET roles = '{responsable_securite,administrateur}' WHERE login = 'v11-clin'$$,
  '23514', 'administrateur et responsable sécurité');
SELECT pg_temp.expect_fail('iam_admin', :A, $$UPDATE account SET roles = '{administrateur,specialiste}' WHERE login = 'v11-clin'$$,
  '23514', 'même règle pour les outils');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET totp_confirmed = true WHERE login = 'v11-clin'$$,
  '23514', 'compte à activer avec un second facteur confirmé');
SELECT pg_temp.expect_fail('iam_app', :A, $$UPDATE account SET totp_secret_enc = decode(repeat('00', 48), 'hex') WHERE login = 'v11-clin'$$,
  '23514', 'compte à activer avec un secret TOTP actif');
SELECT pg_temp.n('iam_account_manager', :A, $$UPDATE account SET roles = '{clinicien,specialiste}' WHERE login = 'v11-clin'$$, 1, 'changer les rôles');
SELECT pg_temp.n('iam_account_manager', :A, $$UPDATE account SET disabled = true, sessions_from = now() WHERE login = 'v11-clin'$$, 1, 'désactiver');
SELECT pg_temp.n('iam_account_manager', :A, $$UPDATE account SET disabled = false WHERE login = 'v11-clin'$$, 1, 'réactiver');
SELECT pg_temp.expect_fail('iam_app', :A, $$UPDATE account SET disabled = true$$, '42501', 'iam_app ne désactive pas');
SELECT pg_temp.expect_fail('iam_app', :A, $$UPDATE account SET sessions_from = NULL$$, '42501', 'iam_app ne rouvre pas une session');

-- ============ Codes d'activation ============
CREATE FUNCTION pg_temp.act(p_account TEXT, p_by TEXT, p_hours INT, p_tenant TEXT DEFAULT 'a1111111-1111-4111-8111-111111111111')
RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO account_activation (id, tenant_id, account_id, purpose, code_phc, created_by, created_at, expires_at)
    VALUES (gen_random_uuid(), %L, %L, ''creation'', %L, %L, now(), now() + interval ''%s hours'')',
    p_tenant, p_account, pg_temp.phc(), p_by, p_hours)
$$;
\set CLIN '''a1000000-0000-4000-8000-000000000002'''
\set ADM  '''a1000000-0000-4000-8000-000000000001'''
\set ADMB '''b1000000-0000-4000-8000-000000000001'''
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act(:CLIN, :ADM, 25), '23514', 'code de plus de 24 heures');
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act(:ADM, :ADM, 24), '23514', 'code pour soi-même');
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act(:CLIN, :ADMB, 24), '23503', 'code émis par un autre tenant');
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act(:ADMB, :ADM, 24), '23503', 'code pour un compte d''un autre tenant');
SELECT pg_temp.expect_fail('iam_account_manager', :A,
  pg_temp.act(:ADMB, :ADM, 24, 'b2222222-2222-4222-8222-222222222222'), '42501', 'code écrit dans un autre tenant');
SELECT pg_temp.expect_fail('iam_account_manager', :A, replace(pg_temp.act(:CLIN, :ADM, 24), pg_temp.phc(), 'code-en-clair'),
  '23514', 'code en clair');
SELECT pg_temp.expect_fail('iam_account_manager', :A, replace(pg_temp.act(:CLIN, :ADM, 24), 'creation', 'autre'),
  '23514', 'usage inconnu');
SELECT pg_temp.n('iam_account_manager', :A, pg_temp.act(:CLIN, :ADM, 24), 1, 'code de 24 heures');
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act(:CLIN, :ADM, 24), '23505', 'second code ouvert');
SELECT pg_temp.expect_fail('iam_app', :A, pg_temp.act(:CLIN, :ADM, 24), '42501', 'iam_app n''émet pas de code');
SELECT pg_temp.expect_fail('iam_admin', :A, pg_temp.act(:CLIN, :ADM, 24), '42501', 'iam_admin n''émet pas de code');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account_activation SET expires_at = expires_at + interval '1 day'$$,
  '42501', 'prolonger un code');
SELECT pg_temp.expect_fail('iam_app', :A, $$UPDATE account_activation SET code_phc = code_phc$$, '42501', 'changer un code');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$DELETE FROM account_activation$$, '42501', 'supprimer un code');
SELECT pg_temp.expect_fail('app_role', :A, $$SELECT 1 FROM account_activation$$, '42501', 'app_role ne lit pas les codes');
SELECT pg_temp.expect_fail('api_app', :A, $$SELECT 1 FROM account_activation$$, '42501', 'api_app ne lit pas les codes');
SELECT pg_temp.expect_fail('revocation_reader', :A, $$SELECT 1 FROM account_activation$$, '42501', 'revocation_reader ne lit pas les codes');
SELECT pg_temp.n('iam_app', :B, $$SELECT id FROM account_activation$$, 0, 'autre tenant : code invisible');
SELECT pg_temp.n('iam_app', :B, $$UPDATE account_activation SET closed_at = now()$$, 0, 'autre tenant : code intact');
SELECT pg_temp.n('iam_app', :A, $$UPDATE account_activation SET closed_at = now() WHERE closed_at IS NULL$$, 1, 'fermer un code');
SELECT pg_temp.n('iam_account_manager', :A, pg_temp.act(:CLIN, :ADM, 24), 1, 'nouveau code après fermeture');
SELECT pg_temp.n('iam_admin', :A, $$UPDATE account_activation SET closed_at = now() WHERE closed_at IS NULL$$, 1, 'les outils annulent un code');

-- ============ Table : RLS forcée, propriétaire, aucun droit à PUBLIC ============
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_class WHERE oid = 'account_activation'::regclass AND relrowsecurity AND relforcerowsecurity
                   AND relowner = 'iam_owner'::regrole) THEN
    RAISE EXCEPTION 'ECHEC : account_activation sans RLS forcée ou mauvais propriétaire';
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.role_table_grants WHERE table_name = 'account_activation'
               AND (grantee = 'PUBLIC' OR privilege_type IN ('DELETE', 'TRUNCATE') AND grantee <> 'iam_owner')) THEN
    RAISE EXCEPTION 'ECHEC : droit de trop sur account_activation';
  END IF;
  RAISE NOTICE 'ok   account_activation : RLS forcée, propriétaire iam_owner, aucun droit à PUBLIC, aucun DELETE';
END $$;
