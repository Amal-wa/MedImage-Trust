-- Tests de V7__api_core.sql et V8__api_emission_exchange.sql, après V1 à V6. Base JETABLE, superutilisateur ; lancé par
-- db/test/run.sh. Aucune donnée réelle : UUID et empreintes calculés ici.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

-- Exécute p_sql sous p_role, tenant de session p_tenant, et exige le SQLState p_state (et le message, s'il est donné).
CREATE FUNCTION pg_temp.expect_fail(p_role TEXT, p_tenant UUID, p_sql TEXT, p_state TEXT, p_label TEXT, p_msg TEXT DEFAULT NULL)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
    EXECUTE format('SET LOCAL ROLE %I', p_role);
    EXECUTE p_sql;
    RAISE EXCEPTION 'AUCUNE_ERREUR' USING ERRCODE = 'XX999';
  EXCEPTION WHEN OTHERS THEN
    IF SQLSTATE = 'XX999' THEN
      RAISE EXCEPTION 'ECHEC DU TEST (accepté à tort) : %', p_label USING ERRCODE = 'XX998';
    ELSIF SQLSTATE <> p_state OR (p_msg IS NOT NULL AND SQLERRM <> p_msg) THEN
      RAISE EXCEPTION 'ECHEC DU TEST : % (SQLState % au lieu de % : %)', p_label, SQLSTATE, p_state, SQLERRM
        USING ERRCODE = 'XX998';
    END IF;
  END;
  RAISE NOTICE 'ok   refusé  [%] %', p_role, p_label;
END $$;

-- Exécute p_sql sous p_role dans le tenant p_tenant : doit réussir.
CREATE FUNCTION pg_temp.run(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql;
  RESET ROLE;
END $$;

CREATE FUNCTION pg_temp.visible(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS BIGINT LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql INTO n;
  RESET ROLE;
  RETURN n;
END $$;

-- UUID et condensat déterministes, lisibles dans les tests.
CREATE FUNCTION pg_temp.u(p TEXT) RETURNS UUID LANGUAGE sql IMMUTABLE AS $$ SELECT md5('mit-test:' || p)::uuid $$;
CREATE FUNCTION pg_temp.h(p TEXT) RETURNS BYTEA LANGUAGE sql IMMUTABLE AS $$ SELECT sha256(convert_to(p, 'UTF8')) $$;
DO $$ BEGIN
  -- Le schéma temporaire est appelé sous d'autres rôles.
  EXECUTE format('GRANT USAGE ON SCHEMA %I TO PUBLIC', (SELECT nspname FROM pg_namespace WHERE oid = pg_my_temp_schema()));
END $$;

-- ============ Structure : RLS forcée, propriétaire, aucun droit dangereux ============
DO $$
DECLARE t TEXT; r TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_issuer','tenant_policy','kek_key','signing_key','image','roni_decision','recipient',
                           'protocol','capability','processing_job','tenant_exchange','emission','reception'] LOOP
    IF NOT (SELECT relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner) = 'api_owner'
              FROM pg_class WHERE oid = t::regclass) THEN
      RAISE EXCEPTION 'ECHEC : % sans ENABLE + FORCE, ou pas à api_owner', t;
    END IF;
    FOREACH r IN ARRAY ARRAY['api_app','api_admin','app_role','iam_app','iam_admin','revocation_reader','iam_account_manager'] LOOP
      CONTINUE WHEN NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r);
      IF has_table_privilege(r, t, 'DELETE') OR has_table_privilege(r, t, 'TRUNCATE') OR has_table_privilege(r, t, 'TRIGGER')
         OR has_table_privilege(r, t, 'REFERENCES') THEN
        RAISE EXCEPTION 'ECHEC : % a DELETE, TRUNCATE, TRIGGER ou REFERENCES sur %', r, t;
      END IF;
      IF r NOT IN ('api_app','api_admin') AND (has_any_column_privilege(r, t, 'SELECT') OR has_any_column_privilege(r, t, 'INSERT')
                                               OR has_any_column_privilege(r, t, 'UPDATE')) THEN
        RAISE EXCEPTION 'ECHEC : % a un droit sur %', r, t;
      END IF;
    END LOOP;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('api_owner','api_app','api_admin')
             AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolcanlogin)) THEN
    RAISE EXCEPTION 'ECHEC : un rôle d''api a un attribut interdit';
  END IF;
  FOREACH t IN ARRAY ARRAY['image','roni_decision','emission','reception','processing_job'] LOOP
    IF has_any_column_privilege('api_admin', t, 'SELECT') THEN
      RAISE EXCEPTION 'ECHEC : l''outil d''administration lit %', t;
    END IF;
  END LOOP;
  RAISE NOTICE 'ok   13 tables : RLS ENABLE + FORCE, api_owner, ni DELETE ni TRUNCATE ; api_admin sans accès aux images ni aux copies';
END $$;

DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY['deposit_reception(uuid,text)','signing_key_lookup(integer)','audit_chain_genesis()',
                           'audit_append(uuid,text,text,text,text,text)'] LOOP
    IF NOT (SELECT prosecdef AND 'search_path=pg_catalog, public' = ANY (proconfig) FROM pg_proc WHERE oid = f::regprocedure) THEN
      RAISE EXCEPTION 'ECHEC : % doit être SECURITY DEFINER avec search_path fixé', f;
    END IF;
  END LOOP;
  IF (SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = 'deposit_reception(uuid,text)'::regprocedure) <> 'api_owner' THEN
    RAISE EXCEPTION 'ECHEC : deposit_reception doit appartenir à api_owner';
  END IF;
  IF (SELECT prorettype FROM pg_proc WHERE oid = 'deposit_reception(uuid,text)'::regprocedure) <> 'void'::regtype THEN
    RAISE EXCEPTION 'ECHEC : deposit_reception ne doit rien rendre';
  END IF;
  IF has_function_privilege('api_app', 'audit_append(uuid,text,text,text,text,text)', 'EXECUTE')
     OR has_function_privilege('app_role', 'audit_append(uuid,text,text,text,text,text)', 'EXECUTE')
     OR has_function_privilege('api_admin', 'deposit_reception(uuid,text)', 'EXECUTE')
     OR has_function_privilege('app_role', 'deposit_reception(uuid,text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'ECHEC : droit d''exécution trop large';
  END IF;
  RAISE NOTICE 'ok   4 fonctions SECURITY DEFINER, search_path fixé ; dépôt réservé à api_app et sans valeur rendue';
END $$;

-- ============ Jeu de données : A émet, B reçoit (relation autorisée), C sans relation ============
INSERT INTO tenant (id, name) VALUES (pg_temp.u('A'), 'api-a'), (pg_temp.u('B'), 'api-b'), (pg_temp.u('C'), 'api-c');
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['A','B','C'] LOOP
    PERFORM set_config('medimage.tenant_id', pg_temp.u(t)::text, true);
    INSERT INTO account (id, tenant_id, login, password_phc, roles, etab)
      VALUES (pg_temp.u('compte-' || t), pg_temp.u(t), 'compte-' || lower(t),
              '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) || '$' || repeat('A', 43), ARRAY['specialiste'], t);
  END LOOP;
END $$;

DO $$
DECLARE t TEXT; k INTEGER := 0;
BEGIN
  FOREACH t IN ARRAY ARRAY['A','B','C'] LOOP
    k := k + 1;
    PERFORM pg_temp.run('api_admin', pg_temp.u(t), format($q$
      INSERT INTO tenant_issuer (tenant_id, issuer_id, label) VALUES (%L, nextval('tenant_issuer_seq'), 'Etablissement %s');
      INSERT INTO tenant_policy (tenant_id, degraded_emission_allowed) VALUES (%L, %L);
      INSERT INTO kek_key (kid, tenant_id, status) VALUES (%s, %L, 'active');
      INSERT INTO signing_key (kid, usage, tenant_id, public_key, valid_from)
        VALUES (%s, 'signature_w', %L, sha256('\x0%s'::bytea), now() - interval '1 hour');
    $q$, pg_temp.u(t), t, pg_temp.u(t), t = 'A', k, pg_temp.u(t), k, pg_temp.u(t), k));
  END LOOP;
  PERFORM pg_temp.run('api_admin', pg_temp.u('A'), format($q$
    INSERT INTO recipient (id, tenant_id, label, institution, flow, recipient_tenant_id, recipient_subject, active) VALUES
      (%L, %L, 'Spécialiste B', 'Etablissement B', 'clinique', %L, %L, true),
      (%L, %L, 'Spécialiste C', 'Etablissement C', 'clinique', %L, %L, true),
      (%L, %L, 'Laboratoire B', 'Etablissement B', 'recherche', %L, %L, true),
      (%L, %L, 'Collègue A', 'Etablissement A', 'clinique', %L, %L, true);
    INSERT INTO tenant_exchange (tenant_id, recipient_tenant_id, flow, active) VALUES (%L, %L, 'clinique', true);
    INSERT INTO protocol (id, tenant_id, label, laboratory_id, token_allowed, active) VALUES (%L, %L, 'Protocole 1', %L, false, true);
  $q$, pg_temp.u('dest-b'), pg_temp.u('A'), pg_temp.u('B'), pg_temp.u('compte-B'),
       pg_temp.u('dest-c'), pg_temp.u('A'), pg_temp.u('C'), pg_temp.u('compte-C'),
       pg_temp.u('labo-b'), pg_temp.u('A'), pg_temp.u('B'), pg_temp.u('compte-B'),
       pg_temp.u('dest-a'), pg_temp.u('A'), pg_temp.u('A'), pg_temp.u('compte-A'),
       pg_temp.u('A'), pg_temp.u('B'),
       pg_temp.u('proto'), pg_temp.u('A'), pg_temp.u('labo-b')));
  RAISE NOTICE 'ok   données de référence écrites par api_admin, dans le tenant de session seulement';
END $$;

SELECT pg_temp.expect_fail('api_admin', pg_temp.u('B'), format(
  'INSERT INTO kek_key (kid, tenant_id, status) VALUES (1, %L, ''retired'')', pg_temp.u('B')), '23514', 'kid retiré sans date');
SELECT pg_temp.expect_fail('api_admin', pg_temp.u('B'), format(
  'UPDATE kek_key SET status = ''retired'', retired_at = now() WHERE kid = 2; INSERT INTO kek_key (kid, tenant_id, status) VALUES (1, %L, ''active'')',
  pg_temp.u('B')), '23505', 'kid déjà attribué à un autre tenant (unique sur la plateforme)');
SELECT pg_temp.expect_fail('api_admin', pg_temp.u('B'), format(
  'INSERT INTO kek_key (kid, tenant_id, status) VALUES (9, %L, ''active'')', pg_temp.u('B')), '23505', 'deux kid actifs pour un tenant');
SELECT pg_temp.expect_fail('api_admin', pg_temp.u('B'), format(
  'INSERT INTO kek_key (kid, tenant_id, status) VALUES (9, %L, ''active'')', pg_temp.u('A')), '42501', 'kid écrit pour un autre tenant');
SELECT pg_temp.expect_fail('api_admin', pg_temp.u('A'), format(
  'INSERT INTO recipient (id, tenant_id, label, institution, flow, recipient_tenant_id, recipient_subject, active) VALUES (%L, %L, ''x'', ''x'', ''clinique'', %L, %L, true)',
  pg_temp.u('x'), pg_temp.u('A'), pg_temp.u('B'), pg_temp.u('compte-C')), '23503', 'destinataire : compte absent du tenant indiqué');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format(
  'INSERT INTO tenant_exchange (tenant_id, recipient_tenant_id, flow, active) VALUES (%L, %L, ''clinique'', true)', pg_temp.u('A'), pg_temp.u('C')),
  '42501', 'relation d''échange créée par l''application');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE tenant_policy SET degraded_emission_allowed = true', '42501',
  'politique modifiée par l''application');

-- ============ Images et RONI ============
SELECT pg_temp.run('api_app', pg_temp.u('A'), format($q$
  INSERT INTO image (id, tenant_id, case_ref, file_id, kek_kid, sha256, size_bytes, modality, pixel_rows, pixel_cols, bits_stored,
                     pixel_representation, state, imported_by)
    VALUES (%L, %L, %L, %L, 1, %L, 1000, 'CR', 512, 512, 12, 0, 'analyse_en_cours', %L);
  UPDATE image SET state = 'roni_proposee', roni_mask_sha256 = %L, roni_blocks = 400, roni_profile_version = 4 WHERE id = %L;
$q$, pg_temp.u('img'), pg_temp.u('A'), pg_temp.u('ref'), pg_temp.u('fic'), pg_temp.h('img'), pg_temp.u('compte-A'),
     pg_temp.h('masque'), pg_temp.u('img')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('UPDATE image SET state = ''marquable'' WHERE id = %L', pg_temp.u('img')),
  '23514', 'marquable sans validation humaine');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format(
  'INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, no_burned_text, decided_by) VALUES (%L, %L, %L, %L, 4, ''valider'', false, %L)',
  pg_temp.u('d0'), pg_temp.u('A'), pg_temp.u('img'), pg_temp.h('masque'), pg_temp.u('compte-A')), '23514', 'validation sans attestation de texte incrusté');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format($q$
  INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, no_burned_text, decided_by)
    VALUES (%L, %L, %L, %L, 4, 'valider', true, %L);
  UPDATE image SET state = 'marquable' WHERE id = %L$q$,
  pg_temp.u('d1'), pg_temp.u('A'), pg_temp.u('img'), pg_temp.h('autre masque'), pg_temp.u('compte-A'), pg_temp.u('img')),
  '23514', 'validation d''un autre masque que celui de l''image');
SELECT pg_temp.run('api_app', pg_temp.u('A'), format($q$
  INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, no_burned_text, decided_by)
    VALUES (%L, %L, %L, %L, 4, 'valider', true, %L);
  UPDATE image SET state = 'marquable' WHERE id = %L$q$,
  pg_temp.u('d2'), pg_temp.u('A'), pg_temp.u('img'), pg_temp.h('masque'), pg_temp.u('compte-A'), pg_temp.u('img')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('UPDATE image SET state = ''roni_proposee'' WHERE id = %L', pg_temp.u('img')),
  '23514', 'retour en arrière de l''état');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE image SET sha256 = sha256', '42501', 'empreinte de l''original modifiée');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'DELETE FROM image', '42501', 'suppression d''une image');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE roni_decision SET decision = decision', '42501', 'décision modifiée');
SELECT pg_temp.expect_fail('api_owner', pg_temp.u('A'), 'UPDATE roni_decision SET decision = decision', '42501', 'décision modifiée par le propriétaire');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('B'), format($q$
  INSERT INTO roni_decision (id, tenant_id, image_id, mask_sha256, profile_version, decision, no_burned_text, decided_by)
    VALUES (%L, %L, %L, %L, 4, 'valider', true, %L)$q$,
  pg_temp.u('d3'), pg_temp.u('B'), pg_temp.u('img'), pg_temp.h('masque'), pg_temp.u('compte-B')), '23503', 'décision sur l''image d''un autre tenant');

-- ============ Émission ============
CREATE FUNCTION pg_temp.emit(p_id TEXT, p_dest TEXT, p_flow TEXT, p_proto TEXT, p_degraded BOOLEAN) RETURNS TEXT
LANGUAGE sql AS $$
  SELECT format('INSERT INTO emission (id, tenant_id, image_id, recipient_id, protocol_id, flow, degraded, requested_by, file_id, kek_kid, '
    'copy_sha256, copy_uid_sha256, signing_kid, proof_sha256, f_commit, token_version, profile_version, effective_bits, qim_delta, '
    'bits_stored, pixel_representation, signed_output) VALUES (%L, %L, %L, %L, %L, %L, %L, %L, %L, 1, %L, %L, %s)',
    pg_temp.u(p_id), pg_temp.u('A'), pg_temp.u('img'), pg_temp.u(p_dest), CASE WHEN p_proto IS NULL THEN NULL ELSE pg_temp.u(p_proto) END,
    p_flow, p_degraded, pg_temp.u('compte-A'), pg_temp.u('fic-' || p_id), pg_temp.h('copie-' || p_id), pg_temp.h('uid-' || p_id),
    CASE WHEN p_degraded THEN 'NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL'
         ELSE format('1, %L, %L, 2, 4, 12, 192, 12, 0, false', pg_temp.h('w-' || p_id), substr(pg_temp.h('f-' || p_id), 1, 16)) END)
$$;
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('e1', 'dest-b', 'clinique', NULL, false));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('e2', 'dest-c', 'clinique', NULL, false));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('e3', 'dest-b', 'clinique', NULL, true));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('e4', 'labo-b', 'recherche', 'proto', false));
SELECT pg_temp.run('api_app', pg_temp.u('A'), pg_temp.emit('e5', 'dest-a', 'clinique', NULL, false));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('e6', 'labo-b', 'recherche', 'proto', true), '23514', 'export de recherche dégradé');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('e6', 'labo-b', 'clinique', NULL, false), '23514', 'flux différent de celui du destinataire');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('e6', 'labo-b', 'recherche', NULL, false), '23514', 'export de recherche sans protocole');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE emission SET degraded = false', '42501', 'émission modifiée par l''application');
SELECT pg_temp.expect_fail('api_owner', pg_temp.u('A'), 'DELETE FROM emission', '42501', 'émission supprimée par le propriétaire');
DO $$ BEGIN
  IF has_column_privilege('api_app', 'emission', 'issued_at', 'INSERT') OR has_column_privilege('api_app', 'roni_decision', 'decided_at', 'INSERT')
     OR has_any_column_privilege('api_app', 'reception', 'INSERT') OR has_any_column_privilege('api_app', 'reception', 'UPDATE') THEN
    RAISE EXCEPTION 'ECHEC : l''application peut dater une émission ou écrire une réception';
  END IF;
  RAISE NOTICE 'ok   dates d''émission et de décision écrites par la base ; réception jamais écrite par l''application';
END $$;
DO $$ BEGIN
  UPDATE tenant_policy SET degraded_emission_allowed = false WHERE tenant_id = pg_temp.u('A');
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), pg_temp.emit('e7', 'dest-b', 'clinique', NULL, true), '23514', 'copie dégradée interdite par la politique');

-- ============ Dépôt chez un autre établissement ============
SELECT pg_temp.run('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''corr-1'')', pg_temp.u('e1')));
DO $$
DECLARE r RECORD;
BEGIN
  SELECT * INTO r FROM reception WHERE emission_id = pg_temp.u('e1');
  IF r.tenant_id IS DISTINCT FROM pg_temp.u('B') OR r.recipient_subject <> pg_temp.u('compte-B') OR r.sender_label <> 'Etablissement A'
     OR r.file_id <> pg_temp.u('fic-e1') OR r.copy_sha256 <> pg_temp.h('copie-e1') OR r.degraded THEN
    RAISE EXCEPTION 'ECHEC : ligne de réception inattendue';
  END IF;
  IF (SELECT count(*) FROM reception) <> 1 THEN RAISE EXCEPTION 'ECHEC : une seule ligne attendue'; END IF;
  SELECT * INTO r FROM audit_log WHERE tenant_id = pg_temp.u('A');
  IF (r.seq, r.type, r.actor, r.resource, r.corr, r.result) IS DISTINCT FROM
     (1::bigint, 'COPY_ISSUED'::text, pg_temp.u('compte-A')::text, 'EMISSION:' || pg_temp.u('e1'), 'corr-1'::text, 'SUCCESS'::text) THEN
    RAISE EXCEPTION 'ECHEC : événement de l''émetteur : %', r;
  END IF;
  SELECT * INTO r FROM audit_log WHERE tenant_id = pg_temp.u('B');
  IF (r.seq, r.type, r.actor, r.resource, r.corr, r.result) IS DISTINCT FROM
     (1::bigint, 'COPY_ISSUED'::text, 'system'::text, 'RECEPTION:' || pg_temp.u('e1'), '-'::text, 'SUCCESS'::text) THEN
    RAISE EXCEPTION 'ECHEC : événement du destinataire : %', r;
  END IF;
  RAISE NOTICE 'ok   dépôt : une ligne de réception chez B, un événement dans chaque chaîne (genèses des deux tenants)';
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''corr-1'')', pg_temp.u('e1')), '23505', 'même copie déposée deux fois');
SELECT pg_temp.run('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''corr-3'')', pg_temp.u('e3')));
SELECT pg_temp.run('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''corr-5'')', pg_temp.u('e5')));
DO $$ BEGIN
  IF (SELECT array_agg(type ORDER BY seq) FROM audit_log WHERE tenant_id = pg_temp.u('B')) <> ARRAY['COPY_ISSUED', 'COPY_ISSUED_DEGRADED']
     OR NOT (SELECT degraded FROM reception WHERE emission_id = pg_temp.u('e3'))
     OR (SELECT array_agg(seq ORDER BY seq) FROM audit_log WHERE tenant_id = pg_temp.u('A')) <> ARRAY[1, 2, 3, 4]::bigint[] THEN
    RAISE EXCEPTION 'ECHEC : copie dégradée non signalée, ou chaînes inattendues';
  END IF;
  RAISE NOTICE 'ok   copie dégradée signalée dans la réception et dans les deux chaînes ; dépôt dans le même établissement';
END $$;

-- Refus : même message et même SQLState dans tous les cas (rien n'est appris sur l'autre tenant).
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e2')), '42501',
  'dépôt sans relation d''échange', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e4')), '42501',
  'relation autorisée pour un autre flux seulement', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('B'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e2')), '42501',
  'émission d''un autre tenant', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', NULL, format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e2')), '42501',
  'sans tenant de session', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('inconnue')), '42501',
  'émission inconnue', 'deposit_reception : depot refuse');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, NULL)', pg_temp.u('e2')), '42501',
  'corrélation absente', 'deposit_reception : depot refuse');
SELECT pg_temp.run('api_admin', pg_temp.u('A'), format(
  'INSERT INTO tenant_exchange (tenant_id, recipient_tenant_id, flow, active) VALUES (%L, %L, ''clinique'', false)', pg_temp.u('A'), pg_temp.u('C')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e2')), '42501',
  'relation désactivée', 'deposit_reception : depot refuse');
SELECT pg_temp.run('api_admin', pg_temp.u('A'), 'UPDATE tenant_exchange SET active = true');
UPDATE tenant SET status = 'suspended' WHERE id = pg_temp.u('C');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e2')), '42501',
  'tenant destinataire suspendu', 'deposit_reception : depot refuse');
UPDATE tenant SET status = 'active' WHERE id = pg_temp.u('C');
SELECT pg_temp.run('api_admin', pg_temp.u('A'), format('UPDATE recipient SET active = false WHERE id = %L', pg_temp.u('dest-c')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT deposit_reception(%L, ''c'')', pg_temp.u('e2')), '42501',
  'destinataire désactivé', 'deposit_reception : depot refuse');

-- Aucune lecture chez l'autre tenant, pendant et après le dépôt ; tenant de session rétabli.
SELECT pg_temp.run('api_admin', pg_temp.u('A'), format('UPDATE recipient SET active = true WHERE id = %L', pg_temp.u('dest-c')));
DO $$
DECLARE a UUID := pg_temp.u('A'); b UUID := pg_temp.u('B'); t TEXT; n BIGINT; before BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', a::text, true);
  before := (SELECT count(*) FROM reception);
  SET LOCAL ROLE api_app;
  PERFORM deposit_reception(pg_temp.u('e2'), 'corr-2');
  IF public.medimage_current_tenant() IS DISTINCT FROM a THEN
    RAISE EXCEPTION 'ECHEC : tenant de session non rétabli après le dépôt';
  END IF;
  -- Même transaction : A ne voit chez lui que son propre dépôt interne (e5), jamais les lignes de B ou C.
  IF (SELECT count(*) FROM reception) <> 1 OR EXISTS (SELECT 1 FROM reception WHERE tenant_id <> a) THEN
    RAISE EXCEPTION 'ECHEC : l''émetteur lit une réception d''un autre tenant';
  END IF;
  RESET ROLE;
  IF (SELECT count(*) FROM reception) <> before + 1 THEN RAISE EXCEPTION 'ECHEC : dépôt absent'; END IF;
  FOREACH t IN ARRAY ARRAY['image','roni_decision','recipient','protocol','processing_job','emission','tenant_policy','kek_key',
                           'signing_key','capability','tenant_issuer','reception'] LOOP
    n := pg_temp.visible('api_app', b, format('SELECT count(*) FROM %I WHERE tenant_id <> %L', t, b));
    IF n <> 0 THEN RAISE EXCEPTION 'ECHEC : B lit % ligne(s) d''un autre tenant dans %', n, t; END IF;
    n := pg_temp.visible('api_app', NULL, format('SELECT count(*) FROM %I', t));
    IF n <> 0 THEN RAISE EXCEPTION 'ECHEC : % ligne(s) visibles sans tenant dans %', n, t; END IF;
  END LOOP;
  IF pg_temp.visible('api_app', b, 'SELECT count(*) FROM reception') <> 2 THEN
    RAISE EXCEPTION 'ECHEC : B doit voir ses 2 copies reçues';
  END IF;
  IF pg_temp.visible('app_role', b, format('SELECT count(*) FROM audit_log WHERE tenant_id <> %L', b)) <> 0 THEN
    RAISE EXCEPTION 'ECHEC : B lit le journal d''un autre tenant';
  END IF;
  RAISE NOTICE 'ok   dépôt : aucune ligne de l''autre tenant lisible, avant, pendant ou après ; tenant de session rétabli';
END $$;
-- Dépôt refusé rattrapé par l'appelant : le tenant de session n'est pas resté celui du destinataire.
DO $$ BEGIN
  PERFORM set_config('medimage.tenant_id', pg_temp.u('A')::text, true);
  SET LOCAL ROLE api_app;
  BEGIN
    PERFORM deposit_reception(pg_temp.u('e1'), 'c');   -- déjà déposée : échoue APRÈS le changement de tenant
    RAISE EXCEPTION 'ECHEC : dépôt en double accepté';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
  IF public.medimage_current_tenant() IS DISTINCT FROM pg_temp.u('A') OR EXISTS (SELECT 1 FROM reception WHERE tenant_id = pg_temp.u('B')) THEN
    RAISE EXCEPTION 'ECHEC : après un dépôt en échec, la session est restée chez le destinataire';
  END IF;
  RESET ROLE;
  RAISE NOTICE 'ok   dépôt en échec rattrapé : session toujours dans le tenant de l''émetteur';
END $$;
SELECT pg_temp.expect_fail('api_app', pg_temp.u('B'), format(
  'INSERT INTO reception (emission_id, tenant_id, recipient_subject, sender_label, flow, modality, degraded, file_id, kek_kid, copy_sha256) '
  'VALUES (%L, %L, %L, ''x'', ''clinique'', ''CR'', false, %L, 1, %L)', pg_temp.u('z'), pg_temp.u('B'), pg_temp.u('compte-B'), pg_temp.u('zz'), pg_temp.h('z')),
  '42501', 'réception écrite directement');
SELECT pg_temp.expect_fail('api_owner', pg_temp.u('B'), 'UPDATE reception SET degraded = false', '42501', 'réception modifiée par le propriétaire');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), format('SELECT audit_append(%L, ''LOGOUT'', ''x'', ''x'', ''SUCCESS'', ''c'')', pg_temp.u('B')),
  '42501', 'écriture directe dans la chaîne d''un autre tenant');

-- ============ Registre des clés publiques ============
DO $$ BEGIN
  IF pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT count(*) FROM signing_key_lookup(1)') <> 1
     OR pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT count(*) FROM signing_key_lookup(999)') <> 0
     OR pg_temp.visible('api_app', pg_temp.u('B'), 'SELECT count(*) FROM signing_key') <> 1 THEN
    RAISE EXCEPTION 'ECHEC : lecture du registre des clés';
  END IF;
  RAISE NOTICE 'ok   clé publique d''un autre établissement lue par son kid exact ; la table reste cloisonnée';
END $$;
DO $$ BEGIN
  UPDATE signing_key SET revocation_reason = 'compromission', revoked_at = '2001-01-01' WHERE kid = 3;
  IF (SELECT revoked_at FROM signing_key WHERE kid = 3) < now() - interval '1 minute' THEN
    RAISE EXCEPTION 'ECHEC : date de révocation choisie par l''appelant';
  END IF;
  RAISE NOTICE 'ok   date de révocation écrite par la base';
END $$;
SELECT pg_temp.expect_fail('api_owner', pg_temp.u('C'), 'UPDATE signing_key SET revocation_reason = NULL, revoked_at = NULL', '42501', 'révocation annulée');
SELECT pg_temp.expect_fail('api_owner', pg_temp.u('A'), 'UPDATE signing_key SET public_key = sha256(public_key)', '42501', 'clé publique remplacée');

-- ============ Traitements ============
SELECT pg_temp.run('api_app', pg_temp.u('A'), format($q$
  INSERT INTO processing_job (id, tenant_id, kind, subject, deadline_at) VALUES (%L, %L, 'verification', %L, now() + interval '5 minutes');
  UPDATE processing_job SET state = 'termine', finished_at = now()$q$, pg_temp.u('job'), pg_temp.u('A'), pg_temp.u('compte-A')));
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'UPDATE processing_job SET state = ''echec'', reason = ''delai''', '23514', 'traitement terminé modifié');

-- ============ Genèse des chaînes (constat 55) ============
DO $$
DECLARE d UUID := (SELECT id FROM tenant WHERE legacy_default);
BEGIN
  IF pg_temp.visible('app_role', pg_temp.u('A'), format('SELECT count(*) FROM (SELECT audit_chain_genesis() g) x WHERE g = audit_genesis(%L)', pg_temp.u('A'))) <> 1
     OR pg_temp.visible('app_role', d, format('SELECT count(*) FROM (SELECT audit_chain_genesis() g) x WHERE g = decode(repeat(''00'', 32), ''hex'')')) <> 1
     OR pg_temp.visible('app_role', NULL, 'SELECT count(*) FROM (SELECT audit_chain_genesis() g) x WHERE g IS NULL') <> 1 THEN
    RAISE EXCEPTION 'ECHEC : genèse de la chaîne du tenant de session';
  END IF;
  RAISE NOTICE 'ok   genèse : zéros pour la chaîne historique, genèse du tenant sinon, aucune sans tenant';
END $$;
SELECT pg_temp.expect_fail('app_role', pg_temp.u('A'), 'SELECT count(*) FROM tenant', '42501', 'registre des tenants lu par app_role');
SELECT pg_temp.expect_fail('api_app', pg_temp.u('A'), 'SELECT count(*) FROM tenant', '42501', 'registre des tenants lu par api_app');

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DES DONNEES METIER SONT PASSES'; END $$;
