-- Tests de V9__api_policy_deposit.sql, sur la base laissée par 003 (mise à jour d'une base qui a déjà des lignes). Base
-- JETABLE, superutilisateur ; lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure ============
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['deposit_reception(uuid,text,uuid,integer)','deposit_targets(text)'] LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner) = 'api_owner'
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à api_owner, avec search_path fixé', f;
    END IF;
    IF NOT has_function_privilege('api_app', f, 'EXECUTE') OR has_function_privilege('api_admin', f, 'EXECUTE')
       OR has_function_privilege('app_role', f, 'EXECUTE') OR has_function_privilege('iam_app', f, 'EXECUTE') THEN
      RAISE EXCEPTION 'ECHEC : % réservée à api_app', f;
    END IF;
  END LOOP;
  IF to_regprocedure('deposit_reception(uuid,text)') IS NOT NULL THEN
    RAISE EXCEPTION 'ECHEC : l''ancien dépôt (fichier de l''émetteur) existe encore';
  END IF;
  IF EXISTS (SELECT 1 FROM tenant_policy WHERE second_person_required) THEN
    RAISE EXCEPTION 'ECHEC : deuxième personne exigée sans décision de l''établissement';
  END IF;
  RAISE NOTICE 'ok   deux fonctions réservées à api_app ; ancien dépôt retiré ; deuxième personne désactivée par défaut';
END $$;

-- ============ Validation de la RONI par une deuxième personne ============
CREATE FUNCTION pg_temp.new_image(p TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), format($q$
    INSERT INTO image (id, tenant_id, case_ref, file_id, kek_kid, sha256, size_bytes, modality, pixel_rows, pixel_cols, bits_stored,
                       pixel_representation, state, imported_by)
      VALUES (%L, %L, %L, %L, 1, %L, 1000, 'CR', 512, 512, 12, 0, 'analyse_en_cours', %L);
    UPDATE image SET state = 'roni_proposee', roni_mask_sha256 = %L, roni_blocks = 400, roni_profile_version = 4 WHERE id = %L;
  $q$, pg_temp.u(p), pg_temp.u('A'), pg_temp.u('ref-' || p), pg_temp.u('fic-' || p), pg_temp.h(p), pg_temp.u('compte-A'),
       pg_temp.h('masque'), pg_temp.u(p)));
END $$;
CREATE FUNCTION pg_temp.decide(p_image TEXT, p_decision TEXT, p_by TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, reason, no_burned_text, decided_by) '
                'VALUES (%L, %L, %L, %L, 4, %L, %L, %L, %L); UPDATE image SET state = %s WHERE id = %L',
    pg_temp.u('dec-' || p_image), pg_temp.u('A'), pg_temp.u(p_image), pg_temp.h('masque'), p_decision,
    CASE p_decision WHEN 'refuser' THEN 'zone_utile_couverte' END, p_decision = 'valider', pg_temp.u(p_by),
    CASE p_decision WHEN 'valider' THEN quote_literal('marquable') ELSE quote_literal('non_marquable') || ', not_markable_reason = ''roni_refusee''' END, pg_temp.u(p_image))
$$;
SELECT pg_temp.new_image('p1'), pg_temp.new_image('p2'), pg_temp.new_image('p3');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.decide('p1', 'valider', 'compte-A'));
DO $$ BEGIN RAISE NOTICE 'ok   politique désactivée : la personne qui a importé peut valider'; END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE tenant_policy SET second_person_required = false', '42501',
  'deuxième personne modifiée par l''application');
SELECT pg_temp.run('api_admin', pg_temp.u('A'), 'UPDATE tenant_policy SET second_person_required = true');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.decide('p2', 'valider', 'compte-A'), '23514',
  'validation par la personne qui a importé', 'roni_decision : deuxieme personne exigee');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.decide('p2', 'valider', 'autre-personne'));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.decide('p3', 'refuser', 'compte-A'));
DO $$ BEGIN
  IF (SELECT state FROM image WHERE id = pg_temp.u('p2')) <> 'marquable' OR (SELECT state FROM image WHERE id = pg_temp.u('p3')) <> 'non_marquable' THEN
    RAISE EXCEPTION 'ECHEC : états après décision';
  END IF;
  RAISE NOTICE 'ok   politique activée : une autre personne valide ; le refus reste ouvert à la personne qui a importé';
END $$;

-- ============ Destinataires joignables et KEK de dépôt ============
CREATE FUNCTION pg_temp.target(p_tenant TEXT, p_flow TEXT, p_dest TEXT) RETURNS BIGINT LANGUAGE sql AS $$
  SELECT pg_temp.visible('api_app', CASE WHEN p_tenant IS NULL THEN NULL ELSE pg_temp.u(p_tenant) END,
    format('SELECT coalesce((SELECT coalesce(kid, 0) FROM deposit_targets(%L) WHERE recipient_id = %L), -1)', p_flow, pg_temp.u(p_dest)))
$$;
DO $$ BEGIN
  IF pg_temp.target('A', 'clinique', 'dest-b') <> 2 OR pg_temp.target('A', 'clinique', 'dest-a') <> 1 OR pg_temp.target('A', 'clinique', 'dest-c') <> 3 THEN
    RAISE EXCEPTION 'ECHEC : KEK active du destinataire';
  END IF;
  -- Autre flux, relation absente, autre tenant, aucun tenant : rien.
  IF pg_temp.target('A', 'recherche', 'dest-b') <> -1 OR pg_temp.target('A', 'recherche', 'labo-b') <> -1
     OR pg_temp.target('B', 'clinique', 'dest-b') <> -1 OR pg_temp.target(NULL, 'clinique', 'dest-b') <> -1 THEN
    RAISE EXCEPTION 'ECHEC : destinataire non joignable rendu';
  END IF;
  PERFORM pg_temp.run('api_admin', pg_temp.u('C'), 'UPDATE kek_key SET status = ''retired'', retired_at = now() WHERE kid = 3');
  IF pg_temp.target('A', 'clinique', 'dest-c') <> 0 THEN RAISE EXCEPTION 'ECHEC : établissement sans KEK active non signalé'; END IF;
  IF pg_temp.visible('api_app', pg_temp.u('A'), 'SELECT count(*) FROM kek_key WHERE tenant_id <> medimage_current_tenant()') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : kid d''un autre tenant lisible directement';
  END IF;
  RAISE NOTICE 'ok   destinataires joignables : relation, flux et tenant de session exigés ; absence de KEK signalée';
END $$;

-- ============ Dépôt avec le fichier du destinataire ============
CREATE FUNCTION pg_temp.emit(p_id TEXT, p_image TEXT, p_dest TEXT, p_degraded BOOLEAN) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO emission (id, tenant_id, image_id, recipient_id, flow, degraded, requested_by, file_id, kek_kid, '
    'copy_sha256, copy_uid_sha256, signing_kid, proof_sha256, f_commit, token_version, profile_version, effective_bits, qim_delta, '
    'bits_stored, pixel_representation, signed_output) VALUES (%L, %L, %L, %L, ''clinique'', %L, %L, %L, 1, %L, %L, %s)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.u(p_image), pg_temp.u(p_dest), p_degraded, pg_temp.u('compte-A'),
    pg_temp.u('fic-' || p_id), pg_temp.h('copie-' || p_id), pg_temp.h('uid-' || p_id),
    CASE WHEN p_degraded THEN 'NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL'
         ELSE format('1, %L, %L, 2, 4, 12, 192, 12, 0, false', pg_temp.h('w-' || p_id), substr(pg_temp.h('f-' || p_id), 1, 16)) END)
$$;
CREATE FUNCTION pg_temp.deposit(p_id TEXT, p_file TEXT, p_kid INTEGER) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('SELECT deposit_reception(%L, ''corr-v9'', %L, %L)', pg_temp.u(p_id), CASE WHEN p_file IS NULL THEN NULL ELSE pg_temp.u(p_file) END, p_kid)
$$;
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('n1', 'p2', 'dest-b', false));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.deposit('n1', 'recu-n1', 1), '42501',
  'copie chiffrée avec la KEK de l''émetteur', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.deposit('n1', 'recu-n1', NULL), '42501',
  'kid absent', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.deposit('n1', 'fic-n1', 2), '42501',
  'fichier de l''émetteur déposé tel quel', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.deposit('n1', NULL, 2), '42501',
  'fichier absent', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('B'), pg_temp.deposit('n1', 'recu-n1', 2), '42501',
  'dépôt demandé par un autre tenant', 'deposit_reception : depot refuse');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('n2', 'p2', 'dest-c', false));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.deposit('n2', 'recu-n2', 3), '42501',
  'KEK retirée du destinataire', 'deposit_reception : depot refuse');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.deposit('n1', 'recu-n1', 2));
SELECT pg_temp.run('api_admin', pg_temp.u('A'), 'UPDATE tenant_policy SET degraded_emission_allowed = true');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('n3', 'p3', 'dest-b', true));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.deposit('n3', 'recu-n3', 2));
DO $$
DECLARE r RECORD;
BEGIN
  SELECT * INTO r FROM reception WHERE emission_id = pg_temp.u('n1');
  IF r.tenant_id <> pg_temp.u('B') OR r.kek_kid <> 2 OR r.file_id <> pg_temp.u('recu-n1') OR r.copy_sha256 <> pg_temp.h('copie-n1') THEN
    RAISE EXCEPTION 'ECHEC : réception inattendue : %', r;
  END IF;
  IF (SELECT array_agg(type || '|' || actor || '|' || resource || '|' || corr ORDER BY seq) FROM audit_log
       WHERE tenant_id = pg_temp.u('A') AND corr = 'corr-v9') <> ARRAY[
         'COPY_ISSUED|' || pg_temp.u('compte-A') || '|EMISSION:' || pg_temp.u('n1') || '|corr-v9',
         'COPY_ISSUED_DEGRADED|' || pg_temp.u('compte-A') || '|EMISSION:' || pg_temp.u('n3') || '|corr-v9',
         'ALERT_RAISED|system|DEGRADED_EMISSION|corr-v9'] THEN
    RAISE EXCEPTION 'ECHEC : journal de l''émetteur';
  END IF;
  IF EXISTS (SELECT 1 FROM audit_log WHERE tenant_id = pg_temp.u('B') AND (corr = 'corr-v9' OR type = 'ALERT_RAISED'))
     OR (SELECT count(*) FROM audit_log WHERE tenant_id = pg_temp.u('B') AND resource = 'RECEPTION:' || pg_temp.u('n3') AND type = 'COPY_ISSUED_DEGRADED') <> 1 THEN
    RAISE EXCEPTION 'ECHEC : journal du destinataire';
  END IF;
  RAISE NOTICE 'ok   dépôt : fichier et KEK du destinataire ; copie dégradée : alerte dans la même transaction';
END $$;

-- ============ 64 destinataires au plus par image ============
DO $$
DECLARE i INTEGER;
BEGIN
  PERFORM set_config('medimage.tenant_id', pg_temp.u('A')::text, true);
  FOR i IN 1..65 LOOP
    INSERT INTO account (id, tenant_id, login, password_phc, roles, etab)
      VALUES (pg_temp.u('m' || i), pg_temp.u('A'), 'membre-' || i, '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) || '$' || repeat('A', 43),
              ARRAY['specialiste'], 'A');
    INSERT INTO recipient (id, tenant_id, label, institution, flow, recipient_tenant_id, recipient_subject, active)
      VALUES (pg_temp.u('dest-m' || i), pg_temp.u('A'), 'Membre ' || i, 'A', 'clinique', pg_temp.u('A'), pg_temp.u('m' || i), true);
  END LOOP;
  FOR i IN 1..64 LOOP
    PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('m' || i, 'p1', 'dest-m' || i, false));
  END LOOP;
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('m65', 'p1', 'dest-m65', false), '23514', '65e destinataire d''une image',
  'emission : trop de destinataires pour cette image');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('m1-bis', 'p1', 'dest-m1', false));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('m65', 'p2', 'dest-m65', false));
DO $$ BEGIN RAISE NOTICE 'ok   64 destinataires acceptés, nouvelle copie pour l''un d''eux acceptée, autre image non concernée'; END $$;

-- ============ Suivi d'une émission ============
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format(
  'INSERT INTO processing_job (id, tenant_id, kind, subject, deadline_at) VALUES (%L, %L, ''emission'', %L, now() + interval ''1 minute'')',
  pg_temp.u('j1'), pg_temp.u('A'), pg_temp.u('compte-A')), '23514', 'suivi d''émission sans destinataire');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format(
  'INSERT INTO processing_job (id, tenant_id, kind, subject, deadline_at, recipient_id) VALUES (%L, %L, ''emission'', %L, now() + interval ''1 minute'', %L)',
  pg_temp.u('j1'), pg_temp.u('A'), pg_temp.u('compte-A'), pg_temp.u('inconnu')), '23503', 'suivi vers un destinataire inconnu');
SELECT pg_temp.run('api_app', pg_temp.u('A'), format(
  'INSERT INTO processing_job (id, tenant_id, kind, subject, deadline_at, recipient_id) VALUES (%L, %L, ''emission'', %L, now() + interval ''1 minute'', %L)',
  pg_temp.u('j1'), pg_temp.u('A'), pg_temp.u('compte-A'), pg_temp.u('dest-b')));

-- ============ Type d'audit SERVICE_NOT_CONFIGURED ============
SELECT audit_append(pg_temp.u('A'), 'SERVICE_NOT_CONFIGURED', 'system', 'KEK', 'FAILURE', '-');
DO $$ BEGIN
  PERFORM audit_append(pg_temp.u('A'), 'TYPE_INCONNU', 'system', 'KEK', 'FAILURE', '-');
  RAISE EXCEPTION 'ECHEC : type d''audit inconnu accepté' USING ERRCODE = 'XX998';
EXCEPTION WHEN check_violation THEN
  RAISE NOTICE 'ok   journal : SERVICE_NOT_CONFIGURED accepté, type inconnu refusé';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V9 SONT PASSES'; END $$;
