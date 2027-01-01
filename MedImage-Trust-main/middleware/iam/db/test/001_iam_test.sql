-- Tests du schéma V3__iam.sql. À lancer sur une base JETABLE, en superutilisateur, par db/test/run.sh.
-- Chaque cas négatif prouve qu'une opération interdite est refusée, et pour la bonne raison (SQLState attendu).
-- Aucune valeur réaliste : condensats et chiffrés de test sont des octets fixes sans signification.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

-- Exécute p_sql sous le rôle p_role et exige l'échec avec le SQLState p_state.
CREATE FUNCTION pg_temp.expect_fail(p_role TEXT, p_sql TEXT, p_state TEXT, p_label TEXT) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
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

-- Condensat PHC de test (forme valide, sans signification : sel et hash à zéro).
CREATE FUNCTION pg_temp.phc() RETURNS TEXT LANGUAGE sql AS $$
  SELECT '$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
$$;

-- ============ Chemin nominal : création par iam_admin ============
BEGIN;
SET LOCAL ROLE iam_admin;
INSERT INTO account (id, login, password_phc, roles, etab)
VALUES ('00000000-0000-4000-8000-000000000001', 'compte-a', pg_temp.phc(), ARRAY['clinicien'], 'H1'),
       ('00000000-0000-4000-8000-000000000002', 'compte-b', pg_temp.phc(), ARRAY['administrateur'], 'H1');
DO $$ BEGIN
  IF (SELECT count(*) FROM account) <> 2 THEN RAISE EXCEPTION 'ECHEC : 2 comptes attendus'; END IF;
  RAISE NOTICE 'ok   2 comptes créés (rôle d''administration)';
END $$;
COMMIT;

-- ============ Unicité et listes blanches (CHECK) ============
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000003', 'compte-a', pg_temp.phc(), ARRAY['clinicien'], 'H1')$q$,
  '23505', 'login déjà pris');
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000004', 'jean.dupont@chu.example', pg_temp.phc(), ARRAY['clinicien'], 'H1')$q$,
  '23514', 'login en forme d''adresse (@)');
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000005', 'Jean Dupont', pg_temp.phc(), ARRAY['clinicien'], 'H1')$q$,
  '23514', 'login avec majuscules et espace (nom saisi)');
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000006', 'compte-c', 'motdepasse-en-clair', ARRAY['clinicien'], 'H1')$q$,
  '23514', 'mot de passe en clair au lieu d''un PHC Argon2id');
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000007', 'compte-d',
      '$argon2i$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      ARRAY['clinicien'], 'H1')$q$,
  '23514', 'Argon2i au lieu d''Argon2id');
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000008', 'compte-e', pg_temp.phc(), ARRAY['super_admin'], 'H1')$q$,
  '23514', 'rôle inconnu');
SELECT pg_temp.expect_fail('iam_admin',
  $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000009', 'compte-f', pg_temp.phc(), ARRAY[]::text[], 'H1')$q$,
  '23514', 'aucun rôle');
SELECT pg_temp.expect_fail('postgres',
  $q$UPDATE account SET totp_secret_enc = '\x00'::bytea WHERE login = 'compte-a'$q$,
  '23514', 'secret TOTP chiffré de mauvaise taille');
SELECT pg_temp.expect_fail('postgres',
  $q$UPDATE account SET totp_confirmed = true WHERE login = 'compte-a'$q$,
  '23514', 'TOTP confirmé sans secret');

-- ============ Droits du rôle applicatif ============
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE account SET roles = ARRAY['administrateur'] WHERE login = 'compte-a'$q$,
  '42501', 'changement de rôle par l''application');
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE account SET etab = 'H2' WHERE login = 'compte-a'$q$,
  '42501', 'changement d''établissement par l''application');
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE account SET login = 'autre' WHERE login = 'compte-a'$q$,
  '42501', 'changement d''identifiant par l''application');
SELECT pg_temp.expect_fail('iam_app', $q$INSERT INTO account (id, login, password_phc, roles, etab) VALUES
     ('00000000-0000-4000-8000-000000000010', 'compte-g', pg_temp.phc(), ARRAY['clinicien'], 'H1')$q$,
  '42501', 'création de compte par l''application');
SELECT pg_temp.expect_fail('iam_app', $q$DELETE FROM account WHERE login = 'compte-a'$q$, '42501', 'suppression de compte');
SELECT pg_temp.expect_fail('iam_app', $q$DELETE FROM revoked_token$q$, '42501', 'suppression directe de révocations');
SELECT pg_temp.expect_fail('iam_app', $q$TRUNCATE revoked_token$q$, '42501', 'TRUNCATE des révocations');
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE revoked_token SET expires_at = now()$q$, '42501', 'modification d''une révocation');
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE refresh_token SET family_id = gen_random_uuid()$q$, '42501',
  'changement de famille d''un jeton de rafraîchissement');
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE auth_code SET redirect_uri = 'https://autre.example/'$q$, '42501',
  'changement de redirect_uri d''un code');
SELECT pg_temp.expect_fail('revocation_reader', $q$INSERT INTO revoked_token VALUES ('AAAAAAAAAAAAAAAAAAAAAA', now())$q$,
  '42501', 'écriture de révocation par api');
SELECT pg_temp.expect_fail('revocation_reader', $q$SELECT * FROM account$q$, '42501', 'lecture des comptes par api');
SELECT pg_temp.expect_fail('revocation_reader', $q$SELECT iam_purge_expired()$q$, '42501', 'purge par api');
SELECT pg_temp.expect_fail('iam_admin', $q$UPDATE account SET password_phc = pg_temp.phc()$q$, '42501',
  'changement de condensat par l''outil d''administration');

-- L'application met à jour les colonnes de connexion.
BEGIN;
SET LOCAL ROLE iam_app;
UPDATE account SET failed_count = 3, failure_window_start = now(), totp_last_step = 1000 WHERE login = 'compte-a';
DO $$ BEGIN
  IF (SELECT failed_count FROM account WHERE login = 'compte-a') <> 3 THEN RAISE EXCEPTION 'ECHEC : compteur'; END IF;
  RAISE NOTICE 'ok   compteurs de connexion mis à jour par l''application';
END $$;
COMMIT;

-- ============ Codes, jetons de rafraîchissement, révocations ============
SELECT pg_temp.expect_fail('iam_app', $q$INSERT INTO auth_code (code_hash, account_id, client_id, redirect_uri, code_challenge,
     auth_time, amr, expires_at) VALUES ('\x00'::bytea, '00000000-0000-4000-8000-000000000001', 'pwa',
     'https://www.medimage.localhost/cb', repeat('A', 43), now(), ARRAY['pwd','otp'], now())$q$,
  '23514', 'code stocké autrement que par un condensat de 32 octets');
SELECT pg_temp.expect_fail('iam_app', $q$INSERT INTO auth_code (code_hash, account_id, client_id, redirect_uri, code_challenge,
     auth_time, amr, expires_at) VALUES (sha256('\x01'::bytea), '00000000-0000-4000-8000-000000000001', 'pwa',
     'https://www.medimage.localhost/cb', 'plain', now(), ARRAY['pwd','otp'], now())$q$,
  '23514', 'code_challenge qui n''est pas un SHA-256 base64url');
SELECT pg_temp.expect_fail('iam_app', $q$INSERT INTO refresh_token (token_hash, family_id, account_id, client_id, auth_time,
     amr, issued_at, expires_at, family_expires_at) VALUES (sha256('\x02'::bytea), gen_random_uuid(),
     '00000000-0000-4000-8000-000000000001', 'pwa', now(), ARRAY['pwd','otp'], now(), now() + interval '9 hours',
     now() + interval '8 hours')$q$,
  '23514', 'jeton de rafraîchissement au-delà de la durée de sa famille');
SELECT pg_temp.expect_fail('iam_app', $q$INSERT INTO revoked_token VALUES ('court', now())$q$, '23514', 'jti mal formé');

BEGIN;
SET LOCAL ROLE iam_app;
INSERT INTO revoked_token VALUES ('expire-depuis-longtemps-0001', now() - interval '2 hours'),
                                 ('encore-valide-000000000001', now() + interval '4 minutes');
INSERT INTO auth_code (code_hash, account_id, client_id, redirect_uri, code_challenge, auth_time, amr, expires_at)
VALUES (sha256('\x03'::bytea), '00000000-0000-4000-8000-000000000001', 'pwa', 'https://www.medimage.localhost/cb',
        repeat('A', 43), now() - interval '3 hours', ARRAY['pwd','otp'], now() - interval '3 hours'),
       (sha256('\x04'::bytea), '00000000-0000-4000-8000-000000000001', 'pwa', 'https://www.medimage.localhost/cb',
        repeat('A', 43), now(), ARRAY['pwd','otp'], now() + interval '60 seconds');
INSERT INTO refresh_token (token_hash, family_id, account_id, client_id, auth_time, amr, issued_at, expires_at,
                           family_expires_at)
VALUES (sha256('\x05'::bytea), gen_random_uuid(), '00000000-0000-4000-8000-000000000001', 'pwa',
        now() - interval '10 hours', ARRAY['pwd','otp'], now() - interval '10 hours', now() - interval '10 hours',
        now() - interval '2 hours'),
       (sha256('\x06'::bytea), gen_random_uuid(), '00000000-0000-4000-8000-000000000001', 'pwa',
        now(), ARRAY['pwd','otp'], now(), now() + interval '15 minutes', now() + interval '8 hours');
DO $$ DECLARE n BIGINT; BEGIN
  n := iam_purge_expired();
  IF n <> 3 THEN RAISE EXCEPTION 'ECHEC : 3 entrées purgées attendues, % obtenue(s)', n; END IF;
  IF (SELECT count(*) FROM revoked_token) <> 1 OR (SELECT count(*) FROM auth_code) <> 1
     OR (SELECT count(*) FROM refresh_token) <> 1 THEN
    RAISE EXCEPTION 'ECHEC : une entrée encore valide a été purgée';
  END IF;
  RAISE NOTICE 'ok   purge : 3 entrées expirées supprimées, les entrées valides restent';
END $$;
COMMIT;
SELECT pg_temp.expect_fail('iam_app', $q$SELECT iam_purge_expired(now() + interval '1 day')$q$, '22023',
  'purge avec un instant futur (effacerait des révocations valides)');

-- ============ Propriété ============
DO $$ BEGIN
  IF (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'iam_owner') IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'ECHEC : iam_owner absent ou avec LOGIN';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public'
             AND tablename IN ('account','auth_code','refresh_token','recovery_code','revoked_token')
             AND tableowner <> 'iam_owner') THEN
    RAISE EXCEPTION 'ECHEC : une table n''appartient pas à iam_owner';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('iam_app','iam_admin','revocation_reader') AND rolcanlogin) THEN
    RAISE EXCEPTION 'ECHEC : un rôle applicatif a LOGIN';
  END IF;
  RAISE NOTICE 'ok   iam_owner (NOLOGIN) possède les tables ; rôles applicatifs sans connexion';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DU SCHEMA IAM SONT PASSES'; END $$;
