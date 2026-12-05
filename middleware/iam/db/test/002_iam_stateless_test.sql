-- Tests de 002_iam_stateless.sql (iam sans état). À lancer par db/test/run.sh, après 001_iam.sql, son test, puis
-- 002_iam_stateless.sql, sur une base JETABLE, en superutilisateur.
-- Chaque cas négatif prouve qu'une opération interdite est refusée, et pour la bonne raison (SQLState attendu).
-- Aucune valeur réaliste : les condensats de test sont des SHA-256 de chaînes sans signification.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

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

-- ============ Tables supprimées ============
DO $$ BEGIN
  IF to_regclass('public.auth_code') IS NOT NULL OR to_regclass('public.refresh_token') IS NOT NULL THEN
    RAISE EXCEPTION 'ECHEC : auth_code ou refresh_token existe encore';
  END IF;
  RAISE NOTICE 'ok   tables auth_code et refresh_token supprimées';
END $$;

-- ============ Usage unique par la liste partagée ============
BEGIN;
SET LOCAL ROLE iam_app;
DO $$ DECLARE n INTEGER; BEGIN
  INSERT INTO revoked_token VALUES ('code-jti-000000000000001', now() + interval '60 seconds') ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION 'ECHEC : premier usage non inscrit'; END IF;
  INSERT INTO revoked_token VALUES ('code-jti-000000000000001', now() + interval '60 seconds') ON CONFLICT DO NOTHING;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'ECHEC : second usage inscrit (rejeu non détecté)'; END IF;
  RAISE NOTICE 'ok   usage unique : second insert sans effet (rejeu détecté), sans droit UPDATE';
END $$;
COMMIT;
SELECT pg_temp.expect_fail('revocation_reader',
  $q$INSERT INTO revoked_token VALUES ('code-jti-par-api-00000001', now()) ON CONFLICT DO NOTHING$q$,
  '42501', 'inscription d''un jti par api');

-- ============ Compteurs de ralentissement ============
SELECT pg_temp.expect_fail('iam_app', $q$INSERT INTO login_throttle (key_hash, scope) VALUES ('\x00'::bytea, 'IP')$q$,
  '23514', 'clé qui ne fait pas 32 octets (adresse en clair)');
SELECT pg_temp.expect_fail('iam_app',
  $q$INSERT INTO login_throttle (key_hash, scope) VALUES (sha256('x'::bytea), 'ACCOUNT')$q$,
  '23514', 'portée inconnue');
SELECT pg_temp.expect_fail('iam_app',
  $q$INSERT INTO login_throttle (key_hash, scope, failed_count) VALUES (sha256('y'::bytea), 'IP', -1)$q$,
  '23514', 'compteur négatif');

BEGIN;
SET LOCAL ROLE iam_app;
INSERT INTO login_throttle (key_hash, scope) VALUES (sha256('IP:198.51.100.1'::bytea), 'IP') ON CONFLICT DO NOTHING;
INSERT INTO login_throttle (key_hash, scope) VALUES (sha256('IP:198.51.100.1'::bytea), 'IP') ON CONFLICT DO NOTHING;
SELECT 1 FROM login_throttle WHERE key_hash = sha256('IP:198.51.100.1'::bytea) FOR NO KEY UPDATE;
UPDATE login_throttle SET failed_count = failed_count + 1, window_start = now()
 WHERE key_hash = sha256('IP:198.51.100.1'::bytea);
DO $$ BEGIN
  IF (SELECT failed_count FROM login_throttle WHERE key_hash = sha256('IP:198.51.100.1'::bytea)) <> 1 THEN
    RAISE EXCEPTION 'ECHEC : compteur';
  END IF;
  RAISE NOTICE 'ok   compteur créé une fois, lu sous verrou et mis à jour par l''application';
END $$;
COMMIT;

SELECT pg_temp.expect_fail('iam_app', $q$UPDATE login_throttle SET key_hash = sha256('autre'::bytea)$q$, '42501',
  'changement de la clé d''un compteur');
SELECT pg_temp.expect_fail('iam_app', $q$UPDATE login_throttle SET scope = 'LOGIN'$q$, '42501',
  'changement de portée d''un compteur');
SELECT pg_temp.expect_fail('iam_app', $q$DELETE FROM login_throttle$q$, '42501', 'suppression directe de compteurs');
SELECT pg_temp.expect_fail('revocation_reader', $q$SELECT * FROM login_throttle$q$, '42501',
  'lecture des compteurs par api');
SELECT pg_temp.expect_fail('iam_admin', $q$SELECT * FROM login_throttle$q$, '42501',
  'lecture des compteurs par l''outil d''administration');

-- ============ Purge ============
BEGIN;
SET LOCAL ROLE iam_app;
INSERT INTO revoked_token VALUES ('famille-expiree-00000001', now() - interval '2 hours');
INSERT INTO login_throttle (key_hash, scope, failed_count, window_start, lockout_level, locked_until) VALUES
  (sha256('IP:inactif'::bytea),       'IP',    2, now() - interval '3 hours', 0, NULL),
  (sha256('LOGIN:attente-finie'::bytea), 'LOGIN', 0, NULL, 2, now() - interval '2 hours'),
  (sha256('IP:remis-a-zero'::bytea),  'IP',    0, NULL, 0, NULL),
  (sha256('IP:fenetre'::bytea),       'IP',    3, now() - interval '1 minute', 0, NULL),
  (sha256('LOGIN:en-attente'::bytea), 'LOGIN', 0, NULL, 1, now() + interval '1 minute'),
  (sha256('IP:attente-recente'::bytea), 'IP',  0, NULL, 3, now() - interval '30 minutes');
DO $$ DECLARE n BIGINT; BEGIN
  n := iam_purge_expired();
  IF n <> 4 THEN RAISE EXCEPTION 'ECHEC : 4 entrées purgées attendues, % obtenue(s)', n; END IF;
  IF EXISTS (SELECT 1 FROM revoked_token WHERE jti = 'famille-expiree-00000001') THEN
    RAISE EXCEPTION 'ECHEC : révocation expirée non purgée';
  END IF;
  IF (SELECT count(*) FROM login_throttle WHERE key_hash IN (sha256('IP:fenetre'::bytea),
        sha256('LOGIN:en-attente'::bytea), sha256('IP:attente-recente'::bytea),
        sha256('IP:198.51.100.1'::bytea))) <> 4 THEN
    RAISE EXCEPTION 'ECHEC : un compteur actif (ou récent) a été purgé';
  END IF;
  RAISE NOTICE 'ok   purge : révocation expirée et 3 compteurs inactifs supprimés, compteurs actifs gardés';
END $$;
COMMIT;
SELECT pg_temp.expect_fail('revocation_reader', $q$SELECT iam_purge_expired()$q$, '42501', 'purge par api');
SELECT pg_temp.expect_fail('iam_app', $q$SELECT iam_purge_expired(now() + interval '1 day')$q$, '22023',
  'purge avec un instant futur');

-- ============ Propriété ============
DO $$ BEGIN
  IF (SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'login_throttle')
     IS DISTINCT FROM 'iam_owner' THEN
    RAISE EXCEPTION 'ECHEC : login_throttle n''appartient pas à iam_owner';
  END IF;
  IF (SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE proname = 'iam_purge_expired') IS DISTINCT FROM 'iam_owner'
     OR NOT (SELECT prosecdef FROM pg_proc WHERE proname = 'iam_purge_expired') THEN
    RAISE EXCEPTION 'ECHEC : iam_purge_expired n''appartient pas à iam_owner ou n''est pas SECURITY DEFINER';
  END IF;
  RAISE NOTICE 'ok   iam_owner possède login_throttle et la purge (SECURITY DEFINER)';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DU SCHEMA IAM SANS ETAT SONT PASSES'; END $$;
