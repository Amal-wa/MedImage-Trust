-- Tests de V12__iam_sessions_password_reset.sql. À lancer par db/test/run.sh, après les migrations précédentes et leurs tests,
-- sur une base JETABLE, en superutilisateur.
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

INSERT INTO tenant (id, name) VALUES ('a1212121-1212-4212-8212-121212121212', 'sessions-a'),
                                     ('b1212121-1212-4212-8212-121212121212', 'sessions-b');
INSERT INTO account (id, tenant_id, login, password_phc, totp_secret_enc, totp_confirmed, roles, etab) VALUES
  ('a1200000-0000-4000-8000-000000000001', 'a1212121-1212-4212-8212-121212121212', 'v12-admin', pg_temp.phc(), NULL, false, '{administrateur}', 'H1'),
  ('a1200000-0000-4000-8000-000000000002', 'a1212121-1212-4212-8212-121212121212', 'v12-clin', pg_temp.phc(), decode(repeat('00', 48), 'hex'), true, '{clinicien}', 'H7'),
  ('a1200000-0000-4000-8000-000000000003', 'a1212121-1212-4212-8212-121212121212', 'v12-robot', pg_temp.phc(), NULL, false, '{service}', 'H1'),
  ('b1200000-0000-4000-8000-000000000001', 'b1212121-1212-4212-8212-121212121212', 'v12-autre', pg_temp.phc(), NULL, false, '{clinicien}', 'H2');

\set A '''a1212121-1212-4212-8212-121212121212'''
\set B '''b1212121-1212-4212-8212-121212121212'''

-- ============ État des sessions : quatre colonnes, en lecture, dans le tenant ============
SELECT pg_temp.n('revocation_reader', :A, $$SELECT tenant_id, id, disabled, sessions_from FROM account$$, 3, 'état des comptes du tenant');
SELECT pg_temp.n('revocation_reader', NULL, $$SELECT id FROM account$$, 0, 'sans tenant : aucun compte');
SELECT pg_temp.expect_fail('revocation_reader', :A, format('SELECT %I FROM account', c), '42501', 'colonne ' || c)
  FROM unnest(ARRAY['login', 'password_phc', 'roles', 'etab', 'totp_secret_enc', 'totp_pending_enc', 'totp_confirmed']) AS c;
SELECT pg_temp.expect_fail('revocation_reader', :A, $$UPDATE account SET disabled = false$$, '42501', 'réactiver un compte');
SELECT pg_temp.expect_fail('revocation_reader', :A, $$UPDATE account SET sessions_from = NULL$$, '42501', 'rouvrir une session');
DO $$ BEGIN
  IF (SELECT array_agg(column_name::text ORDER BY column_name) FROM information_schema.column_privileges
       WHERE table_name = 'account' AND grantee = 'revocation_reader')
     IS DISTINCT FROM ARRAY['disabled', 'id', 'sessions_from', 'tenant_id'] THEN
    RAISE EXCEPTION 'ECHEC : revocation_reader lit autre chose que l''état des sessions';
  END IF;
  RAISE NOTICE 'ok   revocation_reader : quatre colonnes de account, pas une de plus';
END $$;

-- ============ Origine et usage d'un code ============
CREATE FUNCTION pg_temp.act(p_purpose TEXT, p_origin TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO account_activation (id, tenant_id, account_id, purpose, code_phc, created_by, created_at, expires_at, origin_ip)
    VALUES (gen_random_uuid(), ''a1212121-1212-4212-8212-121212121212'', ''a1200000-0000-4000-8000-000000000002'', %L, %L,
            ''a1200000-0000-4000-8000-000000000001'', now(), now() + interval ''24 hours'', %L)', p_purpose, pg_temp.phc(), p_origin)
$$;
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act('mot_de_passe', o), '23514', 'origine qui n''est pas un pseudonyme : ' || o)
  FROM unnest(ARRAY['198.51.100.7', '0123456789ABCDEF', '0123456789abcde', '0123456789abcdef0', '']) AS o;
SELECT pg_temp.expect_fail('iam_account_manager', :A, pg_temp.act('autre', NULL), '23514', 'usage inconnu');
SELECT pg_temp.n('iam_account_manager', :A, pg_temp.act('mot_de_passe', '0123456789abcdef'), 1, 'code de mot de passe oublié, avec origine');
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account_activation SET origin_ip = NULL$$, '42501', 'effacer l''origine');
SELECT pg_temp.expect_fail('iam_app', :A, $$UPDATE account_activation SET origin_ip = NULL$$, '42501', 'iam_app n''efface pas l''origine');
SELECT pg_temp.n('iam_app', :A, $$SELECT origin_ip FROM account_activation WHERE origin_ip = '0123456789abcdef'$$, 1, 'origine lue à l''activation');

-- ============ Mot de passe oublié : une fonction, un seul rôle ============
\set CLIN '''a1200000-0000-4000-8000-000000000002'''
SELECT pg_temp.expect_fail(r, :A, format('SELECT iam_forget_password(%L)', :CLIN), '42501', 'fonction réservée')
  FROM unnest(ARRAY['iam_app', 'iam_admin', 'api_app', 'app_role', 'revocation_reader']) AS r;
SELECT pg_temp.expect_fail('iam_account_manager', :A, $$UPDATE account SET password_phc = NULL$$, '42501', 'aucune autre voie');
-- Rien n'est changé : autre tenant, aucun tenant, compte de service, compte inconnu, compte désactivé.
SELECT pg_temp.n('iam_account_manager', :B, format('SELECT 1 WHERE iam_forget_password(%L)', :CLIN), 0, 'compte d''un autre tenant');
SELECT pg_temp.n('iam_account_manager', :A, $$SELECT 1 WHERE iam_forget_password('a1200000-0000-4000-8000-000000000003')$$, 0, 'compte de service');
SELECT pg_temp.n('iam_account_manager', :A, $$SELECT 1 WHERE iam_forget_password(gen_random_uuid())$$, 0, 'compte inconnu');
UPDATE account SET disabled = true WHERE login = 'v12-clin';
SELECT pg_temp.n('iam_account_manager', :A, format('SELECT 1 WHERE iam_forget_password(%L)', :CLIN), 0, 'compte désactivé');
UPDATE account SET disabled = false WHERE login = 'v12-clin';
DO $$ BEGIN
  IF (SELECT count(*) FROM account WHERE login LIKE 'v12-%' AND password_phc IS NOT NULL) <> 4 THEN
    RAISE EXCEPTION 'ECHEC : un refus a retiré un mot de passe';
  END IF;
END $$;
SELECT pg_temp.n('iam_account_manager', :A, format('SELECT 1 WHERE iam_forget_password(%L)', :CLIN), 1, 'mot de passe oublié');
SELECT pg_temp.n('iam_account_manager', :A, format('SELECT 1 WHERE iam_forget_password(%L)', :CLIN), 0, 'déjà retiré');
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM account WHERE login = 'v12-clin' AND password_phc IS NULL AND totp_secret_enc IS NULL
                   AND totp_pending_enc IS NULL AND NOT totp_confirmed AND roles = '{clinicien}' AND etab = 'H7'
                   AND id = 'a1200000-0000-4000-8000-000000000002') THEN
    RAISE EXCEPTION 'ECHEC : même compte attendu, sans mot de passe ni second facteur';
  END IF;
  IF (SELECT count(*) FROM account WHERE login LIKE 'v12-%' AND password_phc IS NOT NULL) <> 3 THEN
    RAISE EXCEPTION 'ECHEC : un autre compte a été touché';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'iam_forget_password' AND prosecdef
                   AND proowner = 'iam_owner'::regrole AND proconfig IS NOT NULL) THEN
    RAISE EXCEPTION 'ECHEC : iam_forget_password sans propriétaire dédié ou sans search_path fixé';
  END IF;
  RAISE NOTICE 'ok   mot de passe oublié : même compte, rôles et unité ; autres comptes intacts';
END $$;
