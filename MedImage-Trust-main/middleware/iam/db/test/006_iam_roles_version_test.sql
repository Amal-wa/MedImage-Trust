-- Tests de V13__iam_roles_version.sql. À lancer par db/test/run.sh, après les migrations précédentes et leurs tests,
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

INSERT INTO tenant (id, name) VALUES ('a1313131-1313-4313-8313-131313131313', 'roles-a');
\set A '''a1313131-1313-4313-8313-131313131313'''
INSERT INTO account (id, tenant_id, login, password_phc, roles, etab, roles_version) VALUES
  ('a1300000-0000-4000-8000-000000000001', 'a1313131-1313-4313-8313-131313131313', 'v13-clin', pg_temp.phc(), '{clinicien}', 'H1', 41),
  ('a1300000-0000-4000-8000-000000000002', 'a1313131-1313-4313-8313-131313131313', 'v13-temoin', pg_temp.phc(), '{clinicien}', 'H1', DEFAULT);

CREATE FUNCTION pg_temp.v(p_expected INTEGER, p_label TEXT) RETURNS void LANGUAGE plpgsql AS $$
DECLARE v INTEGER;
BEGIN
  SELECT roles_version INTO v FROM account WHERE login = 'v13-clin';
  IF v IS DISTINCT FROM p_expected THEN
    RAISE EXCEPTION 'ECHEC DU TEST : % (version % au lieu de %)', p_label, v, p_expected;
  END IF;
  IF (SELECT roles_version FROM account WHERE login = 'v13-temoin') <> 1 THEN
    RAISE EXCEPTION 'ECHEC DU TEST : % (un autre compte a changé de version)', p_label;
  END IF;
  RAISE NOTICE 'ok   version % : %', p_expected, p_label;
END $$;

SELECT pg_temp.v(1, 'une version choisie à la création est remplacée');
-- Chaque voie qui change les rôles change la version.
SELECT pg_temp.n('iam_account_manager', :A, $$UPDATE account SET roles = '{chercheur}' WHERE login = 'v13-clin'$$, 1, 'rôles par l''API');
SELECT pg_temp.v(2, 'rôles changés par l''API');
SELECT pg_temp.n('iam_admin', :A, $$UPDATE account SET roles = '{clinicien}' WHERE login = 'v13-clin'$$, 1, 'rôles par les outils');
SELECT pg_temp.v(3, 'rôle rendu par les outils : la version ne revient pas');
UPDATE account SET roles = '{chercheur}', roles_version = 1 WHERE login = 'v13-clin';
SELECT pg_temp.v(4, 'version écrite en superutilisateur : remplacée');
UPDATE account SET roles_version = 1 WHERE login = 'v13-clin';
SELECT pg_temp.v(4, 'version seule : gardée');
-- Le reste du compte ne la change pas.
SELECT pg_temp.n('iam_account_manager', :A, $$UPDATE account SET roles = '{chercheur}', disabled = true WHERE login = 'v13-clin'$$, 1, 'mêmes rôles, compte désactivé');
SELECT pg_temp.v(4, 'mêmes rôles');
-- Droits : lecture par ceux qui vérifient un jeton ou gèrent les comptes ; écriture par personne.
SELECT pg_temp.expect_fail(r, :A, $$UPDATE account SET roles_version = 9$$, '42501', 'écrire la version')
  FROM unnest(ARRAY['iam_app', 'iam_admin', 'iam_account_manager', 'revocation_reader', 'api_app', 'app_role']) AS r;
SELECT pg_temp.expect_fail(r, :A, $$SELECT roles_version FROM account$$, '42501', 'lire la version')
  FROM unnest(ARRAY['api_app', 'app_role']) AS r;
SELECT pg_temp.n('revocation_reader', :A, $$SELECT tenant_id, id, disabled, sessions_from, roles_version FROM account$$, 2, 'état des comptes et version');
SELECT pg_temp.expect_fail('revocation_reader', :A, $$SELECT roles FROM account$$, '42501', 'les rôles restent illisibles');
DO $$ BEGIN
  IF (SELECT array_agg(column_name::text ORDER BY column_name) FROM information_schema.column_privileges
       WHERE table_name = 'account' AND grantee = 'revocation_reader')
     IS DISTINCT FROM ARRAY['disabled', 'id', 'roles_version', 'sessions_from', 'tenant_id'] THEN
    RAISE EXCEPTION 'ECHEC : revocation_reader lit autre chose que l''état des sessions';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'account'::regclass AND tgname = 'account_roles_version'
                   AND tgenabled = 'O') THEN
    RAISE EXCEPTION 'ECHEC : déclencheur account_roles_version absent ou désactivé';
  END IF;
  RAISE NOTICE 'ok   revocation_reader : cinq colonnes de account, pas une de plus';
END $$;
SELECT pg_temp.expect_fail(r, :A, $$ALTER TABLE account DISABLE TRIGGER account_roles_version$$, '42501', 'désactiver le déclencheur')
  FROM unnest(ARRAY['iam_app', 'iam_admin', 'iam_account_manager']) AS r;
