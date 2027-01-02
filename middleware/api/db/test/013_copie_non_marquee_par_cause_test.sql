-- Tests de V21__copie_non_marquee_par_cause.sql (RM05, AC09, F09), sur la base laissée par 012. Base JETABLE,
-- superutilisateur ; lancé par db/test/run.sh.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

\ir helpers.sql

-- ============ Structure ============
DO $$ BEGIN
  IF NOT has_function_privilege('api_app', 'unmarked_copy_rule(text)', 'EXECUTE')
     OR has_function_privilege('iam_app', 'unmarked_copy_rule(text)', 'EXECUTE')
     OR (SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = 'unmarked_copy_rule(text)'::regprocedure) <> 'api_owner' THEN
    RAISE EXCEPTION 'ECHEC : droits de unmarked_copy_rule';
  END IF;
  IF (SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = 'deposit_reception(uuid,text,uuid,integer)'::regprocedure) <> 'api_owner'
     OR NOT (SELECT prosecdef FROM pg_proc WHERE oid = 'deposit_reception(uuid,text,uuid,integer)'::regprocedure)
     OR has_function_privilege('api_admin', 'deposit_reception(uuid,text,uuid,integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'ECHEC : deposit_reception a changé de propriétaire ou de droits';
  END IF;
  -- Copies non marquées déjà émises (005) : gardées telles quelles, sans attestation ajoutée après coup.
  IF NOT EXISTS (SELECT 1 FROM emission WHERE degraded AND unmarked_reason IS NULL AND NOT burned_text_attested) THEN
    RAISE EXCEPTION 'ECHEC : copie déjà émise modifiée par la migration';
  END IF;
  RAISE NOTICE 'ok   droits inchangés ; copies déjà émises inchangées';
END $$;

-- ============ Règle par cause ============
DO $$
DECLARE c RECORD;
BEGIN
  FOR c IN SELECT * FROM (VALUES ('capacite_insuffisante', 'permise'), ('marquage_impossible', 'permise'),
      ('annotation_incrustee', 'reglage'), ('overlay_present', 'reglage'), ('roi_insuffisante', 'reglage'), ('roni_refusee', 'reglage'),
      ('controle_copie_echec', 'interdite'), ('profil_non_pris_en_charge', 'interdite'), ('inconnue', 'interdite'), ('', 'interdite'),
      (NULL, 'interdite')) AS v (cause, rule) LOOP
    IF unmarked_copy_rule(c.cause) IS DISTINCT FROM c.rule THEN
      RAISE EXCEPTION 'ECHEC : cause %, règle %', c.cause, unmarked_copy_rule(c.cause);
    END IF;
  END LOOP;
  RAISE NOTICE 'ok   règle de chaque cause ; absente ou inconnue : interdite (RM05)';
END $$;

-- ============ Établissement M (011), destinataire du même établissement ============
SELECT pg_temp.run('api_admin', pg_temp.u('M'), format('INSERT INTO kek_key (kid, tenant_id, status) VALUES (60021, %L, ''active'')', pg_temp.u('M')));
INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES (pg_temp.u('spec-M'), pg_temp.u('M'), 'spec-m',
  '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) || '$' || repeat('A', 43), ARRAY['specialiste'], 'T1');
SELECT pg_temp.run('api_admin', pg_temp.u('M'), format('INSERT INTO recipient (id, tenant_id, label, institution, flow, recipient_tenant_id, recipient_subject, active) '
  'VALUES (%L, %L, ''D'', ''Site M'', ''clinique'', %L, %L, true)', pg_temp.u('dest-M'), pg_temp.u('M'), pg_temp.u('M'), pg_temp.u('spec-M')));
SELECT pg_temp.run('api_app', pg_temp.u('M'), 'SELECT tenant_policy_set(''degraded_emission_allowed'', true, ''admin-m'', ''corr-m4'')');

CREATE FUNCTION pg_temp.emit(p_id TEXT, p_cause TEXT, p_reason TEXT, p_attested BOOLEAN) RETURNS TEXT LANGUAGE sql AS $$
  SELECT format('INSERT INTO emission (id, tenant_id, image_id, recipient_id, flow, degraded, requested_by, file_id, kek_kid, '
    'copy_sha256, copy_uid_sha256, unmarked_reason, burned_text_attested) VALUES (%L, %L, %L, %L, ''clinique'', true, %L, %L, 60021, %L, %L, %L, %L)',
    pg_temp.u(p_id), pg_temp.u('M'), pg_temp.u('v21-' || p_cause), pg_temp.u('dest-M'), pg_temp.u('clin-M'),
    pg_temp.u('fic-' || p_id), pg_temp.h('copie-' || p_id), pg_temp.h('uid-' || p_id), p_reason, p_attested)
$$;

-- Chaque cause × réglage par défaut ou permis × motif × attestation. Résultat attendu écrit ici, pas calculé par la base.
DO $$
DECLARE
  c TEXT; v_setting BOOLEAN; v_reason TEXT; v_attested BOOLEAN; v_expected TEXT; v_got TEXT; n INTEGER := 0;
BEGIN
  FOREACH c IN ARRAY ARRAY['capacite_insuffisante','marquage_impossible','annotation_incrustee','overlay_present','roi_insuffisante',
                           'roni_refusee','controle_copie_echec','profil_non_pris_en_charge'] LOOP
    PERFORM pg_temp.run('api_app', pg_temp.u('M'), format('INSERT INTO image (id, tenant_id, case_ref, file_id, kek_kid, sha256, size_bytes, modality, '
      'pixel_rows, pixel_cols, bits_stored, pixel_representation, state, not_markable_reason, imported_by) '
      'VALUES (%L, %L, %L, %L, 60021, %L, 1000, ''CR'', 512, 512, 12, 0, ''non_marquable'', %L, %L)', pg_temp.u('v21-' || c), pg_temp.u('M'),
      pg_temp.u('ref-v21-' || c), pg_temp.u('fic-v21-' || c), pg_temp.h(c), c, pg_temp.u('clin-M')));
  END LOOP;
  FOREACH v_setting IN ARRAY ARRAY[false, true] LOOP
    PERFORM pg_temp.run('api_app', pg_temp.u('M'), format('SELECT tenant_policy_set(''burned_in_emission_allowed'', %L, ''admin-m'', ''corr-m5'')', v_setting));
    FOREACH c IN ARRAY ARRAY['capacite_insuffisante','marquage_impossible','annotation_incrustee','overlay_present','roi_insuffisante',
                             'roni_refusee','controle_copie_echec','profil_non_pris_en_charge'] LOOP
      FOREACH v_reason IN ARRAY ARRAY[NULL, 'urgence'] LOOP
        FOREACH v_attested IN ARRAY ARRAY[false, true] LOOP
          v_expected := CASE
            WHEN c IN ('controle_copie_echec', 'profil_non_pris_en_charge') THEN 'emission : cause non permise, copie non marquee interdite'
            WHEN c IN ('capacite_insuffisante', 'marquage_impossible') THEN
              CASE WHEN v_reason IS NOT NULL THEN 'emission : motif sans objet pour cette cause'
                   WHEN NOT v_attested THEN 'emission : attestation absente' ELSE 'acceptée' END
            WHEN NOT v_setting OR v_reason IS NULL THEN 'emission : reglage ou motif absent, copie non marquee interdite'
            WHEN v_attested THEN 'emission_attested_check' ELSE 'acceptée' END;
          BEGIN
            PERFORM pg_temp.run('api_app', pg_temp.u('M'), pg_temp.emit('v21-essai', c, v_reason, v_attested));
            RAISE EXCEPTION 'acceptée' USING ERRCODE = 'XX999';
          EXCEPTION WHEN check_violation THEN
            GET STACKED DIAGNOSTICS v_got = CONSTRAINT_NAME;
            v_got := coalesce(nullif(v_got, ''), SQLERRM);
          WHEN SQLSTATE 'XX999' THEN
            v_got := SQLERRM;
          END;
          IF v_got <> v_expected THEN
            RAISE EXCEPTION 'ECHEC : %, réglage %, motif %, attestation % : « % » au lieu de « % »', c, v_setting, v_reason, v_attested, v_got, v_expected;
          END IF;
          n := n + 1;
        END LOOP;
      END LOOP;
    END LOOP;
  END LOOP;
  RAISE NOTICE 'ok   % cas : cause × réglage × motif × attestation (RM05, AC09, F09)', n;
END $$;

-- Texte vu par une personne, même avec une cause permise : le réglage et le motif restent exigés.
SELECT pg_temp.run('api_app', pg_temp.u('M'), format('INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, reason, '
  'no_burned_text, decided_by) VALUES (%L, %L, %L, %L, 4, ''refuser'', ''texte_incruste'', false, %L)', pg_temp.u('dec-v21'), pg_temp.u('M'),
  pg_temp.u('v21-marquage_impossible'), pg_temp.h('masque'), pg_temp.u('clin-M')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('M'), pg_temp.emit('v21-texte', 'marquage_impossible', NULL, true), '23514',
  'attestation contraire à une décision enregistrée', 'emission : reglage ou motif absent, copie non marquee interdite');

-- ============ Attestation au journal, avec son auteur ============
DO $$
DECLARE v_after BIGINT := (SELECT max(seq) FROM audit_log WHERE tenant_id = pg_temp.u('M')); v_rows TEXT[];
BEGIN
  PERFORM pg_temp.run('api_app', pg_temp.u('M'), pg_temp.emit('v21-ok', 'capacite_insuffisante', NULL, true));
  PERFORM pg_temp.run('api_app', pg_temp.u('M'), format('SELECT deposit_reception(%L, ''corr-v21'', %L, 60021)', pg_temp.u('v21-ok'), pg_temp.u('recu-v21')));
  SELECT array_agg(type || '|' || actor || '|' || resource || '|' || corr ORDER BY seq) INTO v_rows FROM audit_log
   WHERE tenant_id = pg_temp.u('M') AND seq > v_after;
  IF v_rows IS DISTINCT FROM ARRAY[
       'COPY_ISSUED_DEGRADED|' || pg_temp.u('clin-M') || '|EMISSION:' || pg_temp.u('v21-ok') || ':atteste|corr-v21',
       'ALERT_RAISED|system|DEGRADED_EMISSION|corr-v21',
       'COPY_ISSUED_DEGRADED|system|RECEPTION:' || pg_temp.u('v21-ok') || '|-'] THEN
    RAISE EXCEPTION 'ECHEC : journal : %', v_rows;
  END IF;
  RAISE NOTICE 'ok   attestation inscrite chez l''émetteur, avec son auteur ; rien chez le destinataire';
END $$;

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DE V21 SONT PASSES'; END $$;
