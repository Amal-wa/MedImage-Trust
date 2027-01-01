-- Tests de V10__api_unmarked_copies_analysis.sql, sur la base laissée par 004 (mise à jour d'une base qui a déjà des
-- lignes). Base JETABLE, superutilisateur ; lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure ============
DO $$
DECLARE f TEXT; t TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['deposit_reception(uuid,text,uuid,integer)','deposit_refused(uuid,text)','emission_registry_lookup(bytea)'] LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) AND pg_get_userbyid(proowner) = 'api_owner'
              FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER, à api_owner, avec search_path fixé', f;
    END IF;
    IF NOT has_function_privilege('api_app', f, 'EXECUTE') OR has_function_privilege('api_admin', f, 'EXECUTE')
       OR has_function_privilege('app_role', f, 'EXECUTE') OR has_function_privilege('iam_app', f, 'EXECUTE') THEN
      RAISE EXCEPTION 'ECHEC : % réservée à api_app', f;
    END IF;
  END LOOP;
  IF has_function_privilege('api_app', 'tenant_exchange_closed()', 'EXECUTE') OR has_function_privilege('api_admin', 'tenant_exchange_closed()', 'EXECUTE') THEN
    RAISE EXCEPTION 'ECHEC : fonction de déclencheur accordée à un compte';
  END IF;
  FOREACH t IN ARRAY ARRAY['verification_result','analysis_result','analysis_accusation'] LOOP
    IF NOT (SELECT relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner) = 'api_owner' FROM pg_class WHERE oid = t::regclass)
       OR has_table_privilege('api_app', t, 'UPDATE') OR has_table_privilege('api_app', t, 'DELETE') OR has_table_privilege('api_app', t, 'TRUNCATE')
       OR has_table_privilege('api_admin', t, 'SELECT') OR has_table_privilege('app_role', t, 'SELECT') THEN
      RAISE EXCEPTION 'ECHEC : droits ou cloisonnement de %', t;
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM tenant_policy WHERE burned_in_emission_allowed OR reject_unmarked_copies) THEN
    RAISE EXCEPTION 'ECHEC : politique activée sans décision de l''établissement';
  END IF;
  RAISE NOTICE 'ok   trois fonctions réservées à api_app ; trois tables cloisonnées en ajout seul ; politiques désactivées par défaut';
END $$;

-- ============ Préparation ============
CREATE FUNCTION pg_temp.policy(p_tenant TEXT, p_set TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.run('api_admin', pg_temp.u(p_tenant), format('INSERT INTO tenant_policy (tenant_id, degraded_emission_allowed) VALUES (%L, false) '
    'ON CONFLICT (tenant_id) DO NOTHING', pg_temp.u(p_tenant)));
  PERFORM pg_temp.run('api_admin', pg_temp.u(p_tenant), 'UPDATE tenant_policy SET ' || p_set);
END $$;
CREATE FUNCTION pg_temp.new_image(p TEXT, p_reason TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), format($q$
    INSERT INTO image (id, tenant_id, case_ref, file_id, kek_kid, sha256, size_bytes, modality, pixel_rows, pixel_cols, bits_stored,
                       pixel_representation, state, imported_by)
      VALUES (%L, %L, %L, %L, 1, %L, 1000, 'CR', 512, 512, 12, 0, 'analyse_en_cours', %L);
  $q$, pg_temp.u(p), pg_temp.u('A'), pg_temp.u('ref-' || p), pg_temp.u('fic-' || p), pg_temp.h(p), pg_temp.u('compte-A')));
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), format(CASE WHEN p_reason IS NULL
    THEN 'UPDATE image SET state = ''roni_proposee'', roni_mask_sha256 = %2$L, roni_blocks = 400, roni_profile_version = 4 WHERE id = %1$L'
    ELSE 'UPDATE image SET state = ''non_marquable'', not_markable_reason = %3$L WHERE id = %1$L' END,
    pg_temp.u(p), pg_temp.h('masque'), p_reason));
END $$;
CREATE FUNCTION pg_temp.emit(p_id TEXT, p_image TEXT, p_dest TEXT, p_reason TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO emission (id, tenant_id, image_id, recipient_id, flow, degraded, requested_by, file_id, kek_kid, '
    'copy_sha256, copy_uid_sha256, unmarked_reason) VALUES (%L, %L, %L, %L, ''clinique'', true, %L, %L, 1, %L, %L, %L)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.u(p_image), pg_temp.u(p_dest), pg_temp.u('compte-A'),
    pg_temp.u('fic-' || p_id), pg_temp.h('copie-' || p_id), pg_temp.h('uid-' || p_id), p_reason)
$$;
CREATE FUNCTION pg_temp.deposit(p_id TEXT, p_kid INTEGER) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('SELECT deposit_reception(%L, ''corr-v10'', %L, %L)', pg_temp.u(p_id), pg_temp.u('recu-' || p_id), p_kid)
$$;
CREATE FUNCTION pg_temp.journal(p_tenant TEXT, p_after BIGINT) RETURNS TEXT[] LANGUAGE sql AS $$
  SELECT coalesce(array_agg(type || '|' || actor || '|' || resource || '|' || result || '|' || corr ORDER BY seq), '{}') FROM audit_log
   WHERE tenant_id = pg_temp.u(p_tenant) AND seq > p_after
$$;
CREATE FUNCTION pg_temp.head(p_tenant TEXT) RETURNS BIGINT LANGUAGE sql AS $$
  SELECT coalesce(max(seq), 0) FROM audit_log WHERE tenant_id = pg_temp.u(p_tenant)
$$;
SELECT pg_temp.new_image('q1', 'annotation_incrustee'), pg_temp.new_image('q2', 'capacite_insuffisante'), pg_temp.new_image('q3', NULL);
-- q3 : la personne signale elle-même un texte incrusté.
SELECT pg_temp.run('api_app', pg_temp.u('A'), format('INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, reason, '
  'no_burned_text, decided_by) VALUES (%L, %L, %L, %L, 4, ''refuser'', ''texte_incruste'', false, %L); '
  'UPDATE image SET state = ''non_marquable'', not_markable_reason = ''roni_refusee'' WHERE id = %3$L',
  pg_temp.u('dec-q3'), pg_temp.u('A'), pg_temp.u('q3'), pg_temp.h('masque'), pg_temp.u('compte-A')));

-- ============ Texte incrusté : copie non marquée interdite par défaut ============
SELECT pg_temp.policy('A', 'degraded_emission_allowed = true, burned_in_emission_allowed = false');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE tenant_policy SET burned_in_emission_allowed = true', '42501',
  'politique « texte incrusté » modifiée par l''application');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE tenant_policy SET reject_unmarked_copies = false', '42501',
  'politique « copies non marquées » modifiée par l''application');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q1', 'dest-b', 'urgence'), '23514',
  'texte incrusté déclaré, politique par défaut', 'emission : texte incruste, copie non marquee interdite');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q3', 'dest-b', 'urgence'), '23514',
  'texte incrusté signalé par une personne, politique par défaut', 'emission : texte incruste, copie non marquee interdite');
SELECT pg_temp.policy('A', 'burned_in_emission_allowed = true');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q1', 'dest-b', NULL), '23514',
  'texte incrusté sans motif', 'emission : texte incruste, copie non marquee interdite');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q1', 'dest-b', 'autre'), '23514', 'motif hors liste');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q2', 'dest-b', 'urgence'), '23514',
  'motif sans texte incrusté', 'emission : motif sans texte incruste');
SELECT pg_temp.policy('A', 'degraded_emission_allowed = false');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q1', 'dest-b', 'urgence'), '23514',
  'mode dégradé interdit, texte incrusté permis', 'emission : mode degrade interdit par la politique');
SELECT pg_temp.policy('A', 'degraded_emission_allowed = true');
DO $$
DECLARE a BIGINT := pg_temp.head('A'); b BIGINT := pg_temp.head('B');
BEGIN
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('b1', 'q1', 'dest-b', 'avis_diagnostique'));
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.deposit('b1', 2));
  IF pg_temp.journal('A', a) <> ARRAY[
       'COPY_ISSUED_DEGRADED|' || pg_temp.u('compte-A') || '|EMISSION:' || pg_temp.u('b1') || ':avis_diagnostique|SUCCESS|corr-v10',
       'ALERT_RAISED|system|DEGRADED_EMISSION|SUCCESS|corr-v10', 'ALERT_RAISED|system|A4|SUCCESS|corr-v10'] THEN
    RAISE EXCEPTION 'ECHEC : journal de l''émetteur : %', pg_temp.journal('A', a);
  END IF;
  IF pg_temp.journal('B', b) <> ARRAY['COPY_ISSUED_DEGRADED|system|RECEPTION:' || pg_temp.u('b1') || '|SUCCESS|-'] THEN
    RAISE EXCEPTION 'ECHEC : journal du destinataire : %', pg_temp.journal('B', b);
  END IF;
  a := pg_temp.head('A');
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('b2', 'q3', 'dest-b', 'continuite_soins'));
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('b3', 'q2', 'dest-b', NULL));
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.deposit('b3', 2));
  IF pg_temp.journal('A', a) <> ARRAY['COPY_ISSUED_DEGRADED|' || pg_temp.u('compte-A') || '|EMISSION:' || pg_temp.u('b3') || '|SUCCESS|corr-v10',
       'ALERT_RAISED|system|DEGRADED_EMISSION|SUCCESS|corr-v10'] THEN
    RAISE EXCEPTION 'ECHEC : une copie dégradée ordinaire garde son journal : %', pg_temp.journal('A', a);
  END IF;
  RAISE NOTICE 'ok   texte incrusté : politique, motif, audit avec motif et alerte A4 dans la transaction du dépôt ; motif jamais donné au destinataire';
END $$;

-- ============ Le destinataire refuse les copies non marquées ============
CREATE FUNCTION pg_temp.job(p_id TEXT, p_image TEXT, p_dest TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO processing_job (id, tenant_id, kind, subject, target_id, deadline_at, recipient_id) '
    'VALUES (%L, %L, ''emission'', %L, %L, now() + interval ''1 minute'', %L)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.u('compte-A'), pg_temp.u(p_image), pg_temp.u(p_dest))
$$;
CREATE FUNCTION pg_temp.refused(p_id TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('SELECT deposit_refused(%L, ''corr-v10'')', pg_temp.u(p_id))
$$;
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.job('r1', 'q2', 'dest-b'));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.refused('r1'), '42501',
  'refus inscrit alors que le destinataire accepte', 'deposit_refused : aucun refus a enregistrer');
SELECT pg_temp.policy('B', 'reject_unmarked_copies = true');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('r1', 'q2', 'dest-b', NULL) || '; ' || pg_temp.deposit('r1', 2), 'MT001',
  'copie non marquée déposée chez un destinataire qui les refuse', 'deposit_reception : copie non marquee refusee par le destinataire');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('B'), pg_temp.refused('r1'), '42501',
  'refus inscrit par un autre tenant', 'deposit_refused : aucun refus a enregistrer');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.job('r2', 'p2', 'dest-b'));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.refused('r2'), '42501',
  'refus inscrit pour une image marquable', 'deposit_refused : aucun refus a enregistrer');
DO $$
DECLARE a BIGINT := pg_temp.head('A'); b BIGINT := pg_temp.head('B');
BEGIN
  IF EXISTS (SELECT 1 FROM reception WHERE emission_id = pg_temp.u('r1')) OR EXISTS (SELECT 1 FROM emission WHERE id = pg_temp.u('r1')) THEN
    RAISE EXCEPTION 'ECHEC : copie refusée enregistrée';
  END IF;
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.refused('r1'));
  IF pg_temp.journal('A', a) <> ARRAY['COPY_REFUSED|' || pg_temp.u('compte-A') || '|EMISSION:' || pg_temp.u('r1') || '|DENIED|corr-v10']
     OR pg_temp.journal('B', b) <> ARRAY['COPY_REFUSED|system|RECEPTION:' || pg_temp.u('r1') || '|DENIED|-'] THEN
    RAISE EXCEPTION 'ECHEC : refus dans les deux chaînes : % / %', pg_temp.journal('A', a), pg_temp.journal('B', b);
  END IF;
  IF (SELECT state || '|' || reason FROM processing_job WHERE id = pg_temp.u('r1')) <> 'echec|refusee_par_destinataire' THEN
    RAISE EXCEPTION 'ECHEC : traitement non clos';
  END IF;
  RAISE NOTICE 'ok   refus du destinataire : rien n''est déposé, un événement dans chaque chaîne, traitement clos avec son motif';
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.refused('r1'), '42501',
  'même refus inscrit deux fois', 'deposit_refused : aucun refus a enregistrer');
-- Une copie marquée n'est pas concernée.
CREATE FUNCTION pg_temp.marked(p_id TEXT, p_image TEXT, p_dest TEXT, p_flow TEXT, p_proto TEXT, p_attested BOOLEAN, p_token INTEGER) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO emission (id, tenant_id, image_id, recipient_id, protocol_id, flow, degraded, requested_by, file_id, kek_kid, '
    'copy_sha256, copy_uid_sha256, signing_kid, proof_sha256, f_commit, token_version, profile_version, effective_bits, qim_delta, '
    'bits_stored, pixel_representation, signed_output, burned_text_attested) VALUES (%L, %L, %L, %L, %L, %L, false, %L, %L, 1, %L, %L, 1, %L, %L, %L, 4, 12, 192, 12, 0, false, %L)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.u(p_image), pg_temp.u(p_dest), CASE WHEN p_proto IS NULL THEN NULL ELSE pg_temp.u(p_proto) END, p_flow,
    pg_temp.u('compte-A'), pg_temp.u('fic-' || p_id), pg_temp.h('copie-' || p_id), pg_temp.h('uid-' || p_id), pg_temp.h('w-' || p_id),
    substr(pg_temp.h('f-' || p_id), 1, 16), p_token, p_attested)
$$;
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.marked('m-ok', 'p2', 'dest-b', 'clinique', NULL, false, 2));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.deposit('m-ok', 2));
DO $$ BEGIN RAISE NOTICE 'ok   copie marquée acceptée par le même destinataire'; END $$;

-- ============ Fermeture d'une relation d'échange ============
DO $$
DECLARE a BIGINT := pg_temp.head('A'); b BIGINT := pg_temp.head('B'); n BIGINT;
BEGIN
  SELECT count(*) INTO n FROM reception WHERE tenant_id = pg_temp.u('B');
  PERFORM pg_temp.run('api_admin', pg_temp.u('A'), format('UPDATE tenant_exchange SET active = false WHERE recipient_tenant_id = %L AND flow = ''clinique''', pg_temp.u('B')));
  IF pg_temp.journal('A', a) <> ARRAY['EXCHANGE_CLOSED|system|to:' || pg_temp.u('B') || ':clinique|SUCCESS|-']
     OR pg_temp.journal('B', b) <> ARRAY['EXCHANGE_CLOSED|system|from:' || pg_temp.u('A') || ':clinique|SUCCESS|-'] THEN
    RAISE EXCEPTION 'ECHEC : fermeture dans les deux chaînes : % / %', pg_temp.journal('A', a), pg_temp.journal('B', b);
  END IF;
  IF n = 0 OR pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT count(*) FROM reception') <> n THEN
    RAISE EXCEPTION 'ECHEC : copies déjà reçues illisibles après la fermeture';
  END IF;
  -- Déjà fermée, puis rouverte : aucun autre événement de fermeture.
  a := pg_temp.head('A');
  PERFORM pg_temp.run('api_admin', pg_temp.u('A'), format('UPDATE tenant_exchange SET active = false WHERE recipient_tenant_id = %L AND flow = ''clinique''', pg_temp.u('B')));
  PERFORM pg_temp.run('api_admin', pg_temp.u('A'), format('UPDATE tenant_exchange SET active = true WHERE recipient_tenant_id = %L AND flow = ''clinique''', pg_temp.u('B')));
  IF pg_temp.head('A') <> a THEN RAISE EXCEPTION 'ECHEC : événement de fermeture sans fermeture'; END IF;
  RAISE NOTICE 'ok   fermeture : un événement dans chaque chaîne, une seule fois ; copies déjà reçues toujours lisibles';
END $$;

-- ============ Export de recherche ============
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.marked('s1', 'p2', 'labo-b', 'recherche', 'proto', true, 0), '23514',
  'export sans habilitation', 'emission : habilitation absente');
SELECT pg_temp.run('api_admin', pg_temp.u('A'), format('INSERT INTO capability (tenant_id, subject, capability, active) VALUES (%L, %L, ''export_recherche'', true) '
  'ON CONFLICT (tenant_id, subject, capability) DO UPDATE SET active = true', pg_temp.u('A'), pg_temp.u('compte-A')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.marked('s1', 'p2', 'labo-b', 'recherche', 'proto', false, 0), '23514', 'export sans attestation');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.marked('s1', 'p2', 'labo-b', 'recherche', 'proto', true, 2), '23514',
  'jeton de liaison que le protocole n''autorise pas', 'emission : jeton non autorise par le protocole');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.marked('s1', 'q2', 'labo-b', 'recherche', 'proto', true, 0), '23514',
  'export d''une image non marquable', 'emission : image non marquable');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.marked('s1', 'p2', 'dest-b', 'clinique', NULL, true, 2), '23514', 'attestation hors recherche');
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.marked('s1', 'p2', 'labo-b', 'recherche', 'proto', true, 0));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.deposit('s1', 2), '42501', 'export sans relation d''échange de recherche',
  'deposit_reception : depot refuse');
DO $$
DECLARE a BIGINT;
BEGIN
  PERFORM pg_temp.run('api_admin', pg_temp.u('A'), format('INSERT INTO tenant_exchange (tenant_id, recipient_tenant_id, flow, active) VALUES (%L, %L, ''recherche'', true) '
    'ON CONFLICT (tenant_id, recipient_tenant_id, flow) DO UPDATE SET active = true', pg_temp.u('A'), pg_temp.u('B')));
  a := pg_temp.head('A');
  PERFORM pg_temp.run('api_app', pg_temp.u('A'), pg_temp.deposit('s1', 2));
  IF pg_temp.journal('A', a) <> ARRAY['RESEARCH_EXPORT|' || pg_temp.u('compte-A') || '|EMISSION:' || pg_temp.u('s1') || ':atteste|SUCCESS|corr-v10'] THEN
    RAISE EXCEPTION 'ECHEC : journal de l''export : %', pg_temp.journal('A', a);
  END IF;
  RAISE NOTICE 'ok   export de recherche : habilitation, attestation, jeton et relation exigés ; attestation au journal';
END $$;

-- ============ Registre des copies ============
DO $$
DECLARE r RECORD; n BIGINT;
BEGIN
  FOR r IN SELECT unnest(ARRAY['A','B','C']) AS t LOOP
    n := pg_temp.visible('api_app', pg_temp.u(r.t), format('SELECT count(*) FROM emission_registry_lookup(%L) WHERE id = %L AND NOT degraded AND signing_kid = 1 '
      'AND effective_bits = 12 AND proof_sha256 = %L', pg_temp.h('uid-m-ok'), pg_temp.u('m-ok'), pg_temp.h('w-m-ok')));
    IF n <> 1 THEN RAISE EXCEPTION 'ECHEC : copie introuvable au registre depuis %', r.t; END IF;
  END LOOP;
  IF pg_temp.visible('api_app', pg_temp.u('B'), format('SELECT count(*) FROM emission_registry_lookup(%L)', pg_temp.h('uid-inconnu'))) <> 0
     OR pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT count(*) FROM emission_registry_lookup(NULL)') <> 0
     OR pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT count(*) FROM emission WHERE tenant_id <> medimage_current_tenant()') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : registre trop ouvert';
  END IF;
  RAISE NOTICE 'ok   registre : lecture technique par condensat exact, depuis tout établissement ; lignes d''un autre toujours cachées';
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), replace(pg_temp.marked('m-bis', 'p2', 'dest-b', 'clinique', NULL, false, 2),
  pg_temp.h('uid-m-bis')::text, pg_temp.h('uid-m-ok')::text), '23505', 'deux copies avec le même identifiant SOP');

-- ============ Résultats d'une vérification et d'une analyse ============
CREATE FUNCTION pg_temp.job_kind(p_id TEXT, p_tenant TEXT, p_kind TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO processing_job (id, tenant_id, kind, subject, deadline_at) VALUES (%L, %L, %L, %L, now() + interval ''1 minute'')',
    pg_temp.u(p_id), pg_temp.u(p_tenant), p_kind, pg_temp.u('compte-' || p_tenant))
$$;
CREATE FUNCTION pg_temp.verdict(p_id TEXT, p_ok BOOLEAN, p_reason TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO verification_result (job_id, tenant_id, file_sha256, conformant, reason) VALUES (%L, %L, %L, %L, %L)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.h(p_id), p_ok, p_reason)
$$;
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.job_kind('v1', 'A', 'verification') || '; ' || pg_temp.job_kind('v2', 'A', 'verification') || '; '
  || pg_temp.job_kind('v3', 'A', 'verification'));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.verdict('v1', true, 'preuve_valide') || '; ' || pg_temp.verdict('v2', false, NULL));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.verdict('v3', true, NULL), '23514', 'conforme sans preuve valide');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.verdict('v3', true, 'roi_modifiee'), '23514', 'conforme avec un motif d''échec');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.verdict('v3', false, 'preuve_valide'), '23514', 'non conforme avec une preuve valide');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.verdict('v3', false, 'autre'), '23514', 'motif de vérification hors liste');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('B'), pg_temp.verdict('v3', false, NULL), '42501', 'résultat écrit pour un autre tenant');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE verification_result SET conformant = true', '42501', 'verdict modifié');
CREATE FUNCTION pg_temp.report(p_id TEXT, p_outcome TEXT, p_threshold TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO analysis_result (job_id, tenant_id, file_sha256, outcome, threshold) VALUES (%L, %L, %L, %L, %s)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.h(p_id), p_outcome, p_threshold)
$$;
CREATE FUNCTION pg_temp.accuse(p_id TEXT, p_dest TEXT, p_score TEXT) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO analysis_accusation (job_id, tenant_id, recipient_id, score, confidence) VALUES (%L, %L, %L, %s, ''elevee'')',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.u(p_dest), p_score)
$$;
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.job_kind('a1', 'A', 'analyse_fuite') || '; ' || pg_temp.job_kind('a2', 'A', 'analyse_fuite') || '; '
  || pg_temp.job_kind('a3', 'A', 'analyse_fuite'));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.report('a1', 'attribue', '100.5') || '; ' || pg_temp.report('a2', 'incertain', '100.5') || '; '
  || pg_temp.report('a3', 'impossible', 'NULL'));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.accuse('a1', 'dest-b', '250'));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.accuse('a1', 'dest-c', '100.5'), '23514', 'destinataire désigné au seuil exact',
  'analysis_accusation : seuil non franchi');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.accuse('a2', 'dest-b', '250'), '23514', 'destinataire désigné par une analyse incertaine',
  'analysis_accusation : seuil non franchi');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.accuse('a3', 'dest-b', '250'), '23514', 'destinataire désigné par une analyse impossible',
  'analysis_accusation : seuil non franchi');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.accuse('a1', 'dest-b', '''NaN'''), '23514', 'score qui n''est pas un nombre');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'DELETE FROM analysis_accusation', '42501', 'accusation effacée');
DO $$ BEGIN
  IF pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT (SELECT count(*) FROM analysis_result) + (SELECT count(*) FROM analysis_accusation) + (SELECT count(*) FROM verification_result)') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : résultats lisibles par un autre tenant';
  END IF;
  RAISE NOTICE 'ok   résultats : cloisonnés, en ajout seul, aucun destinataire désigné sans seuil franchi';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V10 SONT PASSES'; END $$;
