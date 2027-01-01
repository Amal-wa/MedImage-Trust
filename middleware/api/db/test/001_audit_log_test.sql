-- Exigence SEC09 : journal en ajout seul, chaîne recalculée (tests/traceability.csv).
-- Tests du schéma V1__audit_log.sql. À lancer sur une base JETABLE, en superutilisateur, par
--   db/test/run.sh   (qui se place dans db/ : le fichier de vecteurs est lu par un chemin relatif)
-- Chaque cas négatif prouve qu'une attaque est refusée (« test du test ») ; le script
-- s'arrête avec une erreur si un cas négatif passe ou échoue pour la mauvaise raison.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

-- Fabrique une ligne valide (même formule que AuditChain.java : MIT-LOG-v1 ‖ 0x00 ‖ prev ‖ JCS).
CREATE FUNCTION pg_temp.mk(p_seq BIGINT, p_prev BYTEA, p_type TEXT DEFAULT 'AUTH_SUCCESS',
                           p_digest TEXT DEFAULT '') RETURNS SETOF audit_log LANGUAGE sql AS $$
  SELECT p_seq, 1700000000000 + p_seq, p_type, 'user-1', 'res:' || p_seq, 'SUCCESS', 'corr-1', p_digest, p_prev,
         sha256(convert_to('MIT-LOG-v1','UTF8') || '\x00'::bytea || p_prev || convert_to(
           '{"actor":"user-1","corr":"corr-1","digest":"' || p_digest || '","resource":"res:' || p_seq
           || '","result":"SUCCESS","seq":' || p_seq || ',"ts":' || (1700000000000 + p_seq)
           || ',"type":"' || p_type || '"}', 'UTF8'))
$$;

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


-- ============ Vecteurs communs Java / PostgreSQL ============
-- test/audit_hash_vectors.tsv : seq, ts_ms, type, actor, resource, result, corr, digest, prev_hash, entry_hash
-- (hexadécimal). Le même fichier est relu par AuditHashVectorsTest (AuditChain.hash) : les deux côtés doivent
-- trouver le même entry_hash. Ici, le trigger recalcule le hash et refuse (23514) toute ligne qui diffère.
-- Chemin relatif au dossier db/ : lancer par db/test/run.sh.
CREATE TEMP TABLE vec (seq BIGINT, ts_ms BIGINT, type TEXT, actor TEXT, resource TEXT, result TEXT, corr TEXT,
                       digest TEXT, prev_hex TEXT, entry_hex TEXT);
\copy vec FROM 'test/audit_hash_vectors.tsv'
BEGIN;
DO $$ DECLARE r RECORD; BEGIN
  IF (SELECT count(*) FROM vec) < 3 THEN RAISE EXCEPTION 'ECHEC : au moins 3 vecteurs attendus'; END IF;
  FOR r IN SELECT * FROM vec ORDER BY seq LOOP
    BEGIN
      INSERT INTO audit_log VALUES (r.seq, r.ts_ms, r.type, r.actor, r.resource, r.result, r.corr, r.digest,
                                    decode(r.prev_hex, 'hex'), decode(r.entry_hex, 'hex'));
    EXCEPTION WHEN check_violation OR unique_violation THEN
      RAISE EXCEPTION 'ECHEC : vecteur seq % refusé par PostgreSQL (%)', r.seq, SQLERRM;
    END;
  END LOOP;
  IF EXISTS (SELECT 1 FROM vec v JOIN audit_log a USING (seq) WHERE a.entry_hash <> decode(v.entry_hex, 'hex'))
     OR (SELECT count(*) FROM audit_log) <> (SELECT count(*) FROM vec) THEN
    RAISE EXCEPTION 'ECHEC : entry_hash PostgreSQL différent du vecteur';
  END IF;
  RAISE NOTICE 'ok   % vecteurs communs : entry_hash PostgreSQL = entry_hash Java', (SELECT count(*) FROM vec);
END $$;
ROLLBACK;

-- ============ Chemin nominal ============
BEGIN;
SET LOCAL ROLE app_role;
INSERT INTO audit_log SELECT * FROM pg_temp.mk(1, '\x0000000000000000000000000000000000000000000000000000000000000000');
INSERT INTO audit_log SELECT * FROM pg_temp.mk(2, (SELECT entry_hash FROM audit_log WHERE seq = 1));
INSERT INTO audit_log SELECT * FROM pg_temp.mk(3, (SELECT entry_hash FROM audit_log WHERE seq = 2),
       'COPY_ISSUED', repeat('ab', 32));
DO $$ BEGIN
  IF (SELECT count(*) FROM audit_log) <> 3 THEN RAISE EXCEPTION 'ECHEC : 3 lignes attendues'; END IF;
  RAISE NOTICE 'ok   3 entrées chaînées acceptées (rôle applicatif)';
END $$;
COMMIT;

-- ============ Chaîne : refus des entrées hors chaîne ============
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(5, (SELECT entry_hash FROM audit_log WHERE seq = 3))$q$,
  '23505', 'trou de séquence (seq 5 après 3)');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(3, (SELECT entry_hash FROM audit_log WHERE seq = 2))$q$,
  '23505', 'seq déjà présente (rejeu)');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 2))$q$,
  '23505', 'prev_hash qui ne pointe pas sur la tête');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, '\x0000000000000000000000000000000000000000000000000000000000000000')$q$,
  '23505', 'prev_hash de genèse réutilisé');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT r.seq, r.ts_ms, r.type, r.actor, r.resource, r.result, r.corr, r.digest,
            r.prev_hash, sha256('\xdeadbeef'::bytea)
       FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3)) r$q$,
  '23514', 'entry_hash falsifié');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT r.seq, r.ts_ms + 1, r.type, r.actor, r.resource, r.result, r.corr, r.digest,
            r.prev_hash, r.entry_hash
       FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3)) r$q$,
  '23514', 'champ modifié après calcul du hash (ts)');

-- ============ Listes blanches (miroir de AuditEvent.java) ============
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3), 'TYPE_LIBRE')$q$,
  '23514', 'type hors énumération EventType');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3), 'AUTH_SUCCESS', 'AB')$q$,
  '23514', 'condensat invalide');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3), 'AUTH_SUCCESS', repeat('AB', 32))$q$,
  '23514', 'condensat en majuscules');
-- L'acteur est défini dans la ligne elle-même : on construit les lignes à la main (hash recalculé).
CREATE FUNCTION pg_temp.mk_actor(p_actor TEXT) RETURNS SETOF audit_log LANGUAGE sql AS $$
  SELECT 4::bigint, 1700000000004::bigint, 'AUTH_SUCCESS', p_actor, 'res:4', 'SUCCESS', 'corr-1', '',
         h.entry_hash,
         sha256(convert_to('MIT-LOG-v1','UTF8') || '\x00'::bytea || h.entry_hash || convert_to(
           '{"actor":"' || p_actor || '","corr":"corr-1","digest":"","resource":"res:4","result":"SUCCESS","seq":4,"ts":1700000004,"type":"AUTH_SUCCESS"}','UTF8'))
  FROM audit_log h WHERE h.seq = 3
$$;
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk_actor(E'x\r\n2026-01-01 forged')$q$,
  '23514', 'acteur avec CRLF (injection de journal)');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk_actor(repeat('a', 65))$q$,
  '23514', 'acteur de 65 caractères');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk_actor('dr.martin@chu.example')$q$,
  '23514', 'acteur avec @ (adresse, refusée comme dans core)');
SELECT pg_temp.expect_fail('app_role',
  $q$INSERT INTO audit_log SELECT * FROM pg_temp.mk_actor('Jean Dupont')$q$,
  '23514', 'acteur avec espace (nom saisi, pas un identifiant opaque)');

-- ============ Ajout seul : UPDATE / DELETE / TRUNCATE ============
SELECT pg_temp.expect_fail('app_role',        $q$UPDATE audit_log SET result = 'SUCCESS' WHERE seq = 2$q$, '42501', 'UPDATE par le rôle applicatif (droit)');
SELECT pg_temp.expect_fail('postgres',        $q$UPDATE audit_log SET result = 'DENIED'  WHERE seq = 2$q$, '42501', 'UPDATE par le superutilisateur (trigger)');
SELECT pg_temp.expect_fail('app_role',        $q$DELETE FROM audit_log WHERE seq = 1$q$,                   '42501', 'DELETE par le rôle applicatif (droit)');
SELECT pg_temp.expect_fail('postgres',        $q$DELETE FROM audit_log WHERE seq = 1$q$,                   '42501', 'DELETE direct par le superutilisateur (trigger)');
SELECT pg_temp.expect_fail('audit_maint_role',$q$DELETE FROM audit_log WHERE seq = 1$q$,                   '42501', 'DELETE direct par le rôle de maintenance');
SELECT pg_temp.expect_fail('app_role',        $q$TRUNCATE audit_log$q$,                                    '42501', 'TRUNCATE par le rôle applicatif (droit)');
SELECT pg_temp.expect_fail('postgres',        $q$TRUNCATE audit_log$q$,                                    '42501', 'TRUNCATE par le superutilisateur (trigger)');
SELECT pg_temp.expect_fail('app_role',        $q$SELECT audit_purge_through(1)$q$,                         '42501', 'purge appelée par le rôle applicatif');
SELECT pg_temp.expect_fail('audit_maint_role',$q$INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3))$q$,
  '42501', 'INSERT par le rôle de maintenance');

-- ============ Drapeau de purge posé à la main (ancien contournement) ============
-- Avant la correction, SET LOCAL medimage.audit_purge = 'on' suffisait à tout rôle ayant le droit DELETE
-- (propriétaire, superutilisateur) pour effacer la tête ou tout le journal. Le DELETE exige maintenant aussi
-- current_user = propriétaire de audit_purge_through (audit_owner, NOLOGIN).
CREATE FUNCTION pg_temp.expect_fail_flag(p_role TEXT, p_sql TEXT, p_label TEXT) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('medimage.audit_purge', 'on', true);
  PERFORM pg_temp.expect_fail(p_role, p_sql, '42501', p_label);
END $$;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_test_deleter') THEN
    CREATE ROLE audit_test_deleter NOLOGIN;
  END IF;
END $$;
GRANT SELECT, DELETE ON audit_log TO audit_test_deleter;
SELECT pg_temp.expect_fail_flag('postgres', $q$DELETE FROM audit_log WHERE seq = (SELECT max(seq) FROM audit_log)$q$,
  'drapeau posé + DELETE de la tête par le superutilisateur');
SELECT pg_temp.expect_fail_flag('postgres', $q$DELETE FROM audit_log$q$,
  'drapeau posé + DELETE de tout le journal par le superutilisateur');
SELECT pg_temp.expect_fail_flag('audit_test_deleter', $q$DELETE FROM audit_log WHERE seq = 1$q$,
  'drapeau posé + DELETE par un rôle qui a le droit DELETE');
SELECT pg_temp.expect_fail_flag('audit_maint_role', $q$DELETE FROM audit_log WHERE seq = 1$q$,
  'drapeau posé + DELETE direct par le rôle de maintenance');
REVOKE ALL ON audit_log FROM audit_test_deleter;
DROP ROLE audit_test_deleter;
DO $$ BEGIN
  IF (SELECT count(*) FROM audit_log) <> 3 THEN RAISE EXCEPTION 'ECHEC : journal modifié par un DELETE refusé'; END IF;
  RAISE NOTICE 'ok   journal intact après les tentatives (3 lignes)';
END $$;

-- Propriété : table et fonctions à audit_owner, rôle sans connexion.
DO $$ BEGIN
  IF (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'audit_owner') IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'ECHEC : audit_owner absent ou avec LOGIN';
  END IF;
  IF (SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = 'audit_log') <> 'audit_owner' THEN
    RAISE EXCEPTION 'ECHEC : audit_log n''appartient pas à audit_owner';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
             WHERE p.proname IN ('audit_log_check_insert', 'audit_log_forbid', 'audit_log_guard_delete',
                                 'audit_purge_through')
               AND r.rolname <> 'audit_owner') THEN
    RAISE EXCEPTION 'ECHEC : une fonction du journal n''appartient pas à audit_owner';
  END IF;
  RAISE NOTICE 'ok   audit_owner (NOLOGIN) possède la table et les quatre fonctions';
END $$;

-- Limite documentée (audit-schema.md) : un superutilisateur peut prendre le rôle audit_owner (ou désactiver les
-- triggers) ; seul l'ancrage signé le détecte. Le cas est exécuté puis annulé, pour que la limite reste visible.
BEGIN;
SET LOCAL ROLE audit_owner;
SET LOCAL medimage.audit_purge = 'on';
DELETE FROM audit_log WHERE seq = (SELECT max(seq) FROM audit_log);
DO $$ BEGIN
  RAISE NOTICE 'ok   limite documentée : un superutilisateur devenu audit_owner peut effacer (annulé ; détecté par l''ancrage)';
END $$;
ROLLBACK;

-- ============ Purge de rétention ============
SELECT pg_temp.expect_fail('audit_maint_role', $q$SELECT audit_purge_through(3)$q$, '22023', 'purge de la tête');
SELECT pg_temp.expect_fail('audit_maint_role', $q$SELECT audit_purge_through(99)$q$, '22023', 'purge au-delà de la tête');

BEGIN;
SET LOCAL ROLE audit_maint_role;
DO $$ DECLARE n BIGINT; BEGIN
  n := audit_purge_through(1);
  IF n <> 1 THEN RAISE EXCEPTION 'ECHEC : 1 ligne purgée attendue, % obtenue(s)', n; END IF;
  IF (SELECT min(seq) FROM audit_log) <> 2 THEN RAISE EXCEPTION 'ECHEC : première entrée attendue = 2'; END IF;
  RAISE NOTICE 'ok   purge du préfixe seq <= 1 (rôle de maintenance)';
END $$;
COMMIT;

-- Après purge, le drapeau de purge ne doit pas rester actif et la chaîne doit pouvoir continuer.
SELECT pg_temp.expect_fail('postgres', $q$DELETE FROM audit_log WHERE seq = 2$q$, '42501', 'DELETE direct après une purge');
BEGIN;
SET LOCAL ROLE app_role;
INSERT INTO audit_log SELECT * FROM pg_temp.mk(4, (SELECT entry_hash FROM audit_log WHERE seq = 3));
DO $$ BEGIN RAISE NOTICE 'ok   la chaîne continue après la purge (seq 4)'; END $$;
COMMIT;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DU SCHEMA AUDIT_LOG SONT PASSES'; END $$;
