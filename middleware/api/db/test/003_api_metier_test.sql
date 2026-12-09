-- Tests de V6__api_metier.sql (registres métier d'api). Base JETABLE, superutilisateur ; lancé par db/test/run.sh
-- après 001 et 002. Chaque cas négatif prouve qu'un accès ou une écriture interdite est refusée ; le script s'arrête
-- au premier écart.
\set ON_ERROR_STOP on
SET client_min_messages = notice;

-- Exécute p_sql sous le rôle p_role, tenant de session p_tenant (NULL : non réglé), et exige le SQLState p_state.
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

-- Exécute p_sql sous le rôle p_role dans le tenant p_tenant ; doit réussir.
CREATE FUNCTION pg_temp.run(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql;
  RESET ROLE;
END $$;

-- Nombre de lignes visibles sous p_role avec le tenant de session p_tenant (NULL : non réglé).
CREATE FUNCTION pg_temp.visible(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE n BIGINT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql INTO n;
  RESET ROLE;
  RETURN n;
END $$;

-- Valeur unique rendue par p_sql sous le rôle p_role dans le tenant p_tenant.
CREATE FUNCTION pg_temp.value(p_role TEXT, p_tenant UUID, p_sql TEXT) RETURNS TEXT
LANGUAGE plpgsql AS $$
DECLARE v TEXT;
BEGIN
  PERFORM set_config('medimage.tenant_id', coalesce(p_tenant::text, ''), true);
  EXECUTE format('SET LOCAL ROLE %I', p_role);
  EXECUTE p_sql INTO v;
  RESET ROLE;
  RETURN v;
END $$;

-- Tenants E (émetteur) et R (destinataire), comptes de R, établissements (superutilisateur, hors sécurité au niveau
-- des lignes : préparation seulement).
INSERT INTO tenant (id, name) VALUES ('11111111-1111-4111-8111-111111111111', 'emetteur-e'),
                                     ('22222222-2222-4222-8222-222222222222', 'destinataire-r'),
                                     ('33333333-3333-4333-8333-333333333333', 'suspendu-s');
UPDATE tenant SET status = 'suspended' WHERE id = '33333333-3333-4333-8333-333333333333';
INSERT INTO account (id, tenant_id, login, password_phc, roles, etab) VALUES
  ('a0000000-0000-4000-8000-000000000001', '22222222-2222-4222-8222-222222222222', 'specialiste.r',
   '$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
   ARRAY['specialiste'], 'ETAB-R'),
  ('a0000000-0000-4000-8000-000000000002', '22222222-2222-4222-8222-222222222222', 'clinicien.r',
   '$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
   ARRAY['clinicien'], 'ETAB-R');
INSERT INTO etablissement (tenant_id, issuer_id, libelle) VALUES
  ('11111111-1111-4111-8111-111111111111', 1001, 'Etablissement E'),
  ('22222222-2222-4222-8222-222222222222', 1002, 'Etablissement R');

-- ============ Structure : ENABLE + FORCE, politique, propriétaire, aucun rôle d'application avec BYPASSRLS ============
DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['etablissement','image','decision_roni','destinataire','emission','copie_recue',
                           'cle_publique','traitement','alerte','parametre'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_class c WHERE c.oid = ('public.' || t)::regclass
                   AND c.relrowsecurity AND c.relforcerowsecurity) THEN
      RAISE EXCEPTION 'ECHEC : % sans ENABLE + FORCE ROW LEVEL SECURITY', t;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.tablename = t AND p.qual LIKE '%medimage_current_tenant()%'
                   AND p.with_check LIKE '%medimage_current_tenant()%') THEN
      RAISE EXCEPTION 'ECHEC : % sans politique de tenant (USING et WITH CHECK)', t;
    END IF;
    IF (SELECT tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = t) <> 'api_owner' THEN
      RAISE EXCEPTION 'ECHEC : % n''appartient pas à api_owner', t;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = ('public.' || t)::regclass
                   AND a.attname = 'tenant_id' AND a.attnotnull)
       OR NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = ('public.' || t)::regclass AND k.contype = 'f'
                      AND k.confrelid = 'public.tenant'::regclass) THEN
      RAISE EXCEPTION 'ECHEC : % sans tenant_id non nul référençant tenant', t;
    END IF;
    IF has_table_privilege('api_app', 'public.' || t, 'DELETE') OR has_table_privilege('api_app', 'public.' || t, 'TRUNCATE')
       OR has_table_privilege('audit_maint_role', 'public.' || t, 'DELETE') THEN
      RAISE EXCEPTION 'ECHEC : DELETE ou TRUNCATE accordé sur %', t;
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('api_app','api_owner','app_role','audit_maint_role','iam_admin')
             AND (rolbypassrls OR rolsuper OR rolcanlogin)) THEN
    RAISE EXCEPTION 'ECHEC : un rôle d''api a BYPASSRLS, SUPERUSER ou LOGIN';
  END IF;
  IF (SELECT r.rolname FROM pg_proc p JOIN pg_roles r ON r.oid = p.proowner
      WHERE p.oid = 'public.audit_chain_genesis(uuid)'::regprocedure) <> 'platform_owner'
     OR NOT (SELECT prosecdef FROM pg_proc WHERE oid = 'public.audit_chain_genesis(uuid)'::regprocedure)
     OR NOT EXISTS (SELECT 1 FROM pg_proc WHERE oid = 'public.audit_chain_genesis(uuid)'::regprocedure
                    AND array_to_string(proconfig, ',') LIKE 'search_path=pg_catalog, public%') THEN
    RAISE EXCEPTION 'ECHEC : audit_chain_genesis doit être SECURITY DEFINER, search_path fixé, à platform_owner';
  END IF;
  IF has_function_privilege('api_app', 'public.audit_chain_genesis(uuid)', 'EXECUTE')
       AND NOT pg_has_role('api_app', 'app_role', 'USAGE')
     OR has_function_privilege('iam_admin', 'public.audit_chain_genesis(uuid)', 'EXECUTE')
     OR has_function_privilege('revocation_reader', 'public.audit_chain_genesis(uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'ECHEC : audit_chain_genesis exécutable par un rôle qui n''écrit ni ne lit la chaîne';
  END IF;
  IF has_table_privilege('api_app', 'public.copie_recue', 'INSERT')
     OR has_column_privilege('api_app', 'public.emission', 'issued_at', 'INSERT')
     OR has_column_privilege('api_app', 'public.emission', 'issued_at', 'UPDATE')
     OR has_column_privilege('api_app', 'public.cle_publique', 'cle', 'UPDATE')
     OR has_table_privilege('api_app', 'public.tenant', 'SELECT')
     OR has_table_privilege('api_app', 'public.account', 'SELECT') THEN
    RAISE EXCEPTION 'ECHEC : droit de trop pour api_app (copie_recue, issued_at, clé, registre, comptes)';
  END IF;
  RAISE NOTICE 'ok   10 tables : tenant_id, ENABLE + FORCE, politique, api_owner ; aucun DELETE ; droits d''api_app bornés';
END $$;

-- ============ Genèse de la chaîne d'audit (constat 55) ============
DO $$
DECLARE
  d UUID := (SELECT id FROM tenant WHERE legacy_default);
BEGIN
  IF NOT (SELECT legacy_chain FROM tenant WHERE id = d) THEN
    RAISE EXCEPTION 'ECHEC : le test attend une chaîne historique (001 et 002 la créent)';
  END IF;
  IF pg_temp.value('app_role', NULL, format('SELECT encode(audit_chain_genesis(%L), ''hex'')', d)) <> repeat('00', 32) THEN
    RAISE EXCEPTION 'ECHEC : genèse du tenant historique différente de zéro';
  END IF;
  IF pg_temp.value('audit_maint_role', NULL,
       $q$SELECT encode(audit_chain_genesis('11111111-1111-4111-8111-111111111111'), 'hex')$q$)
     <> encode(audit_genesis('11111111-1111-4111-8111-111111111111'), 'hex') THEN
    RAISE EXCEPTION 'ECHEC : genèse d''un tenant ordinaire différente de audit_genesis';
  END IF;
  RAISE NOTICE 'ok   genèse : zéros pour la chaîne historique, audit_genesis(tenant) sinon (app_role, audit_maint_role)';
END $$;
SELECT pg_temp.expect_fail('app_role', NULL, $q$SELECT audit_chain_genesis(gen_random_uuid())$q$, '22023',
  'genèse d''un tenant inconnu');
SELECT pg_temp.expect_fail('revocation_reader', NULL,
  $q$SELECT audit_chain_genesis('11111111-1111-4111-8111-111111111111')$q$, '42501', 'genèse sans droit EXECUTE');
-- Chaîne d'un tenant ordinaire partie de zéros : refusée par le trigger d'insertion (genèse du tenant exigée).
SELECT pg_temp.expect_fail('app_role', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO audit_log (seq, ts_ms, type, actor, resource, result, corr, digest, prev_hash, entry_hash, tenant_id)
  VALUES (1, 1, 'AUTH_SUCCESS', 'u', 'r', 'SUCCESS', 'c', '', decode(repeat('00', 32), 'hex'),
          decode(repeat('00', 32), 'hex'), '11111111-1111-4111-8111-111111111111')$q$, '23505',
  'chaîne d''un tenant ordinaire partie de la genèse à zéro');

-- ============ Établissement ============
SELECT pg_temp.expect_fail('postgres', NULL, $q$INSERT INTO etablissement (tenant_id, issuer_id, libelle)
  VALUES ('33333333-3333-4333-8333-333333333333', 1001, 'Autre')$q$, '23505', 'issuer_id déjà pris sur la plateforme');
SELECT pg_temp.expect_fail('postgres', NULL, $q$INSERT INTO etablissement (tenant_id, issuer_id, libelle)
  VALUES ('00000000-0000-0000-0000-000000000000', 7, 'Plateforme')$q$, '23514', 'établissement de la plateforme');
SELECT pg_temp.expect_fail('iam_admin', '11111111-1111-4111-8111-111111111111', $q$INSERT INTO etablissement
  (tenant_id, issuer_id, libelle) VALUES ('33333333-3333-4333-8333-333333333333', 3003, 'Autre')$q$, '42501',
  'établissement d''un autre tenant que celui de la session');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$INSERT INTO etablissement
  (tenant_id, issuer_id, libelle) VALUES ('11111111-1111-4111-8111-111111111111', 3004, 'X')$q$, '42501',
  'api ne crée pas d''établissement');
DO $$ BEGIN
  IF pg_temp.visible('api_app', '11111111-1111-4111-8111-111111111111', 'SELECT count(*) FROM etablissement') <> 1
     OR pg_temp.visible('api_app', NULL, 'SELECT count(*) FROM etablissement') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : établissement visible hors de son tenant';
  END IF;
  RAISE NOTICE 'ok   établissement : son tenant seulement ; sans tenant : aucune ligne';
END $$;

-- ============ Images et décisions RONI ============
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO image (id, tenant_id, sha256, modalite, lignes, colonnes, bits_stored, pixel_representation, b_eff, etat,
                     roni_blocs, profil_version, mask_digest, kid_stockage, auteur)
  VALUES ('b0000000-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111', sha256('img1'), 'CT', 512,
          512, 12, 0, 12, 'roni_proposee', 400, 4, sha256('mask1'), 1, 'c0000000-0000-4000-8000-000000000001')$q$);
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222', $q$
  INSERT INTO image (id, tenant_id, sha256, modalite, lignes, colonnes, bits_stored, pixel_representation, etat,
                     kid_stockage, auteur)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', sha256('x'), 'CT', 1, 1, 8, 0, 'marquable', 1,
          gen_random_uuid())$q$, '42501', 'image écrite dans un autre tenant que celui de la session');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO image (id, tenant_id, sha256, modalite, lignes, colonnes, bits_stored, pixel_representation, etat,
                     kid_stockage, auteur)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', sha256('x'), 'US', 1, 1, 8, 0, 'marquable', 1,
          gen_random_uuid())$q$, '23514', 'modalité hors liste');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO image (id, tenant_id, sha256, modalite, lignes, colonnes, bits_stored, pixel_representation, etat,
                     kid_stockage, auteur)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', sha256('x'), 'CT', 1, 1, 8, 0, 'non_marquable',
          1, gen_random_uuid())$q$, '23514', 'image non marquable sans motif');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE image SET sha256 = sha256('autre') WHERE id = 'b0000000-0000-4000-8000-000000000001'$q$, '42501',
  'condensat de l''original modifié');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  DELETE FROM image WHERE id = 'b0000000-0000-4000-8000-000000000001'$q$, '42501', 'image supprimée');
DO $$ BEGIN
  IF pg_temp.visible('api_app', '22222222-2222-4222-8222-222222222222', 'SELECT count(*) FROM image') <> 0
     OR pg_temp.visible('api_app', NULL, 'SELECT count(*) FROM image') <> 0
     OR pg_temp.visible('api_app', '11111111-1111-4111-8111-111111111111', 'SELECT count(*) FROM image') <> 1 THEN
    RAISE EXCEPTION 'ECHEC : image visible hors de son tenant';
  END IF;
  RAISE NOTICE 'ok   image : écrite et lue dans son tenant seulement';
END $$;

SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO decision_roni (id, tenant_id, image_id, decision, validateur, profil_version, mask_digest)
  VALUES ('d0000000-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111',
          'b0000000-0000-4000-8000-000000000001', 'valider', 'c0000000-0000-4000-8000-000000000002', 4,
          sha256('mask1'))$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO decision_roni (id, tenant_id, image_id, decision, validateur, profil_version, mask_digest)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'b0000000-0000-4000-8000-000000000001',
          'refuser', gen_random_uuid(), 4, sha256('mask1'))$q$, '23514', 'refus sans motif');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO decision_roni (id, tenant_id, image_id, decision, motif, validateur, profil_version, mask_digest)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'b0000000-0000-4000-8000-000000000001',
          'refuser', E'motif\u0001', gen_random_uuid(), 4, sha256('mask1'))$q$, '23514', 'motif avec caractère de contrôle');
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222', $q$
  INSERT INTO decision_roni (id, tenant_id, image_id, decision, validateur, profil_version, mask_digest)
  VALUES (gen_random_uuid(), '22222222-2222-4222-8222-222222222222', 'b0000000-0000-4000-8000-000000000001',
          'valider', gen_random_uuid(), 4, sha256('mask1'))$q$, '23503', 'décision sur l''image d''un autre tenant');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE decision_roni SET decision = 'refuser', motif = 'changé après coup'$q$, '42501', 'décision modifiée');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE decision_roni SET decision = 'refuser', motif = 'changé après coup'$q$, '42501',
  'décision modifiée par le superutilisateur (trigger)');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$DELETE FROM decision_roni$q$, '42501',
  'décision supprimée par le superutilisateur (trigger)');
SELECT pg_temp.expect_fail('postgres', NULL, $q$TRUNCATE decision_roni$q$, '42501', 'décisions vidées (trigger)');

-- ============ Destinataires et émissions ============
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO destinataire (id, tenant_id, destinataire_tenant, destinataire_compte, flux, libelle, etablissement_libelle)
  VALUES ('e0000000-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111',
          '22222222-2222-4222-8222-222222222222', 'a0000000-0000-4000-8000-000000000001', 'clinique',
          'Specialiste R', 'Etablissement R'),
         ('e0000000-0000-4000-8000-000000000002', '11111111-1111-4111-8111-111111111111',
          '22222222-2222-4222-8222-222222222222', 'a0000000-0000-4000-8000-000000000002', 'clinique',
          'Clinicien R', 'Etablissement R'),
         ('e0000000-0000-4000-8000-000000000003', '11111111-1111-4111-8111-111111111111',
          '33333333-3333-4333-8333-333333333333', 'a0000000-0000-4000-8000-000000000001', 'clinique',
          'Tenant suspendu', 'Etablissement S')$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO destinataire (id, tenant_id, destinataire_tenant, destinataire_compte, flux, libelle, etablissement_libelle)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', '00000000-0000-0000-0000-000000000000',
          gen_random_uuid(), 'clinique', 'Plateforme', 'Plateforme')$q$, '23514', 'destinataire dans la plateforme');

CREATE FUNCTION pg_temp.emission(p_id UUID, p_dest UUID) RETURNS void LANGUAGE sql AS $$
  SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', format($q$
    INSERT INTO emission (id, tenant_id, image_id, destinataire_id, flux, etat, kid, version_s, b_eff, mask_digest,
                          sop_instance_uid, sha256_copie, degradee, emetteur)
    VALUES (%L, '11111111-1111-4111-8111-111111111111', 'b0000000-0000-4000-8000-000000000001', %L, 'clinique',
            'en_cours', 1, 2, 12, sha256('mask1'), '1.2.826.0.1.3680043.10.1', sha256('copie'), false,
            'c0000000-0000-4000-8000-000000000001')$q$, p_id, p_dest))
$$;
SELECT pg_temp.emission('f0000000-0000-4000-8000-000000000001', 'e0000000-0000-4000-8000-000000000001');
DO $$ BEGIN
  IF pg_temp.value('api_app', '11111111-1111-4111-8111-111111111111',
       $q$SELECT (abs(extract(epoch FROM issued_at - now())) < 60 AND issued_at = date_trunc('second', issued_at))::text
          FROM emission WHERE id = 'f0000000-0000-4000-8000-000000000001'$q$) <> 'true' THEN
    RAISE EXCEPTION 'ECHEC : issued_at non posé par la base à la seconde';
  END IF;
  RAISE NOTICE 'ok   émission : issued_at posé par la base (à la seconde, comme la charge W)';
END $$;
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO emission (id, tenant_id, image_id, destinataire_id, flux, etat, degradee, emetteur, issued_at)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'b0000000-0000-4000-8000-000000000001',
          'e0000000-0000-4000-8000-000000000001', 'clinique', 'en_cours', false, gen_random_uuid(),
          '2020-01-01T00:00:00Z')$q$, '42501', 'issued_at fourni par l''application');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO emission (id, tenant_id, image_id, destinataire_id, flux, etat, degradee, emetteur, issued_at)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'b0000000-0000-4000-8000-000000000001',
          'e0000000-0000-4000-8000-000000000001', 'clinique', 'en_cours', false, gen_random_uuid(),
          '2020-01-01T00:00:00Z')$q$, '23514', 'issued_at antidaté (trigger, superutilisateur)');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO emission (id, tenant_id, image_id, destinataire_id, flux, etat, degradee, emetteur)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'b0000000-0000-4000-8000-000000000001',
          'e0000000-0000-4000-8000-000000000001', 'clinique', 'emise', false, gen_random_uuid())$q$, '23514',
  'émission née dans un état final');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE emission SET sha256_copie = sha256('autre') WHERE id = 'f0000000-0000-4000-8000-000000000001'$q$, '42501',
  'condensat de la copie modifié (droit de colonne)');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE emission SET sha256_copie = sha256('autre') WHERE id = 'f0000000-0000-4000-8000-000000000001'$q$, '42501',
  'condensat de la copie modifié (trigger, superutilisateur)');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$
  DELETE FROM emission$q$, '42501', 'émission supprimée (trigger, superutilisateur)');

-- ============ Livraison (§ 4) ============
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222', $q$
  INSERT INTO copie_recue (id, tenant_id, emetteur_tenant, etablissement_emetteur, destinataire_compte, flux, modalite,
                           issuer_id, issued_at, sop_instance_uid, sha256, degradee, kid_stockage)
  VALUES (gen_random_uuid(), '22222222-2222-4222-8222-222222222222', '11111111-1111-4111-8111-111111111111', 'X',
          gen_random_uuid(), 'clinique', 'CT', 1, now(), '1.2', sha256('x'), true, 1)$q$, '42501',
  'copie reçue écrite sans livrer_copie()');
SELECT pg_temp.expect_fail('api_app', NULL, $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000001', 1)$q$,
  '42501', 'livraison sans tenant de session');
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222',
  $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000001', 1)$q$, '42501',
  'livraison de l''émission d''un autre tenant');
DO $$
DECLARE
  dest TEXT;
BEGIN
  dest := pg_temp.value('api_app', '11111111-1111-4111-8111-111111111111',
    $q$SELECT tenant_destinataire('f0000000-0000-4000-8000-000000000001')::text$q$);
  IF dest <> '22222222-2222-4222-8222-222222222222' THEN
    RAISE EXCEPTION 'ECHEC : tenant destinataire lu dans destinataire attendu, obtenu %', dest;
  END IF;
  dest := pg_temp.value('api_app', '11111111-1111-4111-8111-111111111111',
    $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000001', 7)::text$q$);
  IF dest <> '22222222-2222-4222-8222-222222222222'
     OR current_setting('medimage.tenant_id', true) <> '11111111-1111-4111-8111-111111111111' THEN
    RAISE EXCEPTION 'ECHEC : livraison (tenant rendu %, tenant de session non rétabli)', dest;
  END IF;
  IF pg_temp.visible('api_app', '22222222-2222-4222-8222-222222222222',
       $q$SELECT count(*) FROM copie_recue WHERE id = 'f0000000-0000-4000-8000-000000000001' AND issuer_id = 1001
          AND destinataire_compte = 'a0000000-0000-4000-8000-000000000001' AND kid_stockage = 7
          AND etablissement_emetteur = 'Etablissement E' AND modalite = 'CT'$q$) <> 1
     OR pg_temp.visible('api_app', '11111111-1111-4111-8111-111111111111', 'SELECT count(*) FROM copie_recue') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : copie reçue absente du tenant destinataire, ou visible chez l''émetteur';
  END IF;
  RAISE NOTICE 'ok   livraison : tenant destinataire lu dans destinataire, copie_recue écrite chez lui seulement';
END $$;
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE emission SET etat = 'emise' WHERE id = 'f0000000-0000-4000-8000-000000000001'$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE emission SET etat = 'annulee' WHERE id = 'f0000000-0000-4000-8000-000000000001'$q$, '42501',
  'émission déjà finale modifiée');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111',
  $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000001', 1)$q$, '42501', 'livraison d''une émission terminée');

-- Compte sans rôle compatible avec le flux, tenant suspendu, destinataire inactif : refus, rien n'est écrit.
SELECT pg_temp.emission('f0000000-0000-4000-8000-000000000002', 'e0000000-0000-4000-8000-000000000002');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111',
  $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000002', 1)$q$, '42501',
  'livraison à un compte sans rôle compatible avec le flux');
SELECT pg_temp.emission('f0000000-0000-4000-8000-000000000003', 'e0000000-0000-4000-8000-000000000003');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111',
  $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000003', 1)$q$, '42501', 'livraison à un tenant suspendu');
UPDATE account SET locked_until = now() + interval '1 hour' WHERE id = 'a0000000-0000-4000-8000-000000000001';
SELECT pg_temp.emission('f0000000-0000-4000-8000-000000000004', 'e0000000-0000-4000-8000-000000000001');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111',
  $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000004', 1)$q$, '42501', 'livraison à un compte verrouillé');
UPDATE account SET locked_until = NULL WHERE id = 'a0000000-0000-4000-8000-000000000001';
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE destinataire SET actif = false WHERE id = 'e0000000-0000-4000-8000-000000000001'$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111',
  $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000004', 1)$q$, '42501', 'livraison à un destinataire inactif');
DO $$ BEGIN
  IF (SELECT count(*) FROM copie_recue) <> 1 THEN
    RAISE EXCEPTION 'ECHEC : une livraison refusée a laissé une copie reçue';
  END IF;
  IF pg_temp.value('api_app', '11111111-1111-4111-8111-111111111111',
       $q$SELECT coalesce(tenant_destinataire('f0000000-0000-4000-8000-000000000004')::text, 'refusé')$q$) <> 'refusé' THEN
    RAISE EXCEPTION 'ECHEC : tenant destinataire rendu pour un destinataire inactif';
  END IF;
  RAISE NOTICE 'ok   livraisons refusées : aucune copie reçue écrite';
END $$;
-- Livraison annulée avec la transaction de l'émetteur : rien ne reste chez le destinataire.
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE destinataire SET actif = true WHERE id = 'e0000000-0000-4000-8000-000000000001'$q$);
DO $$
BEGIN
  BEGIN
    PERFORM pg_temp.value('api_app', '11111111-1111-4111-8111-111111111111',
      $q$SELECT livrer_copie('f0000000-0000-4000-8000-000000000004', 1)::text$q$);
    RAISE EXCEPTION 'interruption simulée' USING ERRCODE = 'XX001';
  EXCEPTION WHEN SQLSTATE 'XX001' THEN
    NULL;
  END;
  IF (SELECT count(*) FROM copie_recue) <> 1 THEN
    RAISE EXCEPTION 'ECHEC : copie reçue restée après l''annulation de la transaction de l''émetteur';
  END IF;
  RAISE NOTICE 'ok   livraison dans la transaction de l''émetteur : annulée avec elle';
END $$;
SELECT pg_temp.expect_fail('postgres', '22222222-2222-4222-8222-222222222222', $q$
  UPDATE copie_recue SET sha256 = sha256('autre')$q$, '42501', 'copie reçue modifiée (trigger, superutilisateur)');
SELECT pg_temp.expect_fail('postgres', '22222222-2222-4222-8222-222222222222', $q$DELETE FROM copie_recue$q$, '42501',
  'copie reçue supprimée (trigger, superutilisateur)');

-- ============ Clés publiques ============
SELECT pg_temp.run('iam_admin', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO cle_publique (id, tenant_id, kid_libelle, kid, issuer_id, etablissement, usage, cle, valide_du, statut, propre)
  VALUES ('90000000-0000-4000-8000-000000000001', '11111111-1111-4111-8111-111111111111', '1001.1.signature_w', 1,
          1001, 'Etablissement E', 'signature_w', sha256('pk'), now() - interval '1 day', 'active', true)$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO cle_publique (id, tenant_id, kid_libelle, kid, issuer_id, etablissement, usage, cle, valide_du, statut, propre)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'x', 1, 1001, 'E', 'signature_w',
          sha256('pk2'), now(), 'active', false)$q$, '23505', 'même (émetteur, kid, usage) deux fois');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO cle_publique (id, tenant_id, kid_libelle, kid, issuer_id, etablissement, usage, cle, valide_du, statut, propre)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'y', 2, 1001, 'E', 'signature_w',
          decode('00', 'hex'), now(), 'active', false)$q$, '23514', 'clé de longueur différente de 32 octets');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE cle_publique SET cle = sha256('autre')$q$, '42501', 'clé publique remplacée (trigger)');
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE cle_publique SET statut = 'revoquee', revoquee_le = now(), motif_revocation = 'compromission'
  WHERE id = '90000000-0000-4000-8000-000000000001'$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE cle_publique SET statut = 'active', revoquee_le = NULL, motif_revocation = NULL$q$, '42501',
  'clé révoquée réactivée');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  DELETE FROM cle_publique$q$, '42501', 'clé supprimée');

-- ============ Traitements ============
SELECT pg_temp.run('api_app', '22222222-2222-4222-8222-222222222222', $q$
  INSERT INTO traitement (id, tenant_id, type, etat, sha256_fichier, demandeur)
  VALUES ('70000000-0000-4000-8000-000000000001', '22222222-2222-4222-8222-222222222222', 'verification', 'en_cours',
          sha256('fichier'), 'a0000000-0000-4000-8000-000000000001')$q$);
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222', $q$
  UPDATE traitement SET etat = 'termine', termine_le = now() WHERE id = '70000000-0000-4000-8000-000000000001'$q$,
  '23514', 'vérification terminée sans verdict');
SELECT pg_temp.run('api_app', '22222222-2222-4222-8222-222222222222', $q$
  UPDATE traitement SET etat = 'termine', verdict = 'conforme', motif = 'preuve_valide', termine_le = now()
  WHERE id = '70000000-0000-4000-8000-000000000001'$q$);
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222', $q$
  UPDATE traitement SET verdict = 'non_conforme' WHERE id = '70000000-0000-4000-8000-000000000001'$q$, '42501',
  'traitement terminé modifié');
SELECT pg_temp.expect_fail('api_app', '22222222-2222-4222-8222-222222222222', $q$
  INSERT INTO traitement (id, tenant_id, type, etat, seuil, sha256_fichier, demandeur)
  VALUES (gen_random_uuid(), '22222222-2222-4222-8222-222222222222', 'analyse', 'en_cours', 'NaN', sha256('f'),
          gen_random_uuid())$q$, '23514', 'seuil NaN');

-- ============ Alertes ============
SELECT pg_temp.run('audit_maint_role', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO alerte (id, tenant_id, regle, gravite, acteur, audit_seq)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'A5', 'haute', 'compte-1', 3)$q$);
SELECT pg_temp.expect_fail('audit_maint_role', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO alerte (id, tenant_id, regle, gravite, acteur, audit_seq)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'A5', 'haute', 'compte-1', 3)$q$, '23505',
  'même alerte deux fois pour le même événement');
SELECT pg_temp.expect_fail('audit_maint_role', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO alerte (id, tenant_id, regle, gravite, acteur)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'A9', 'haute', 'x')$q$, '23514', 'règle hors liste');
SELECT pg_temp.expect_fail('audit_maint_role', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO alerte (id, tenant_id, regle, gravite, acteur)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'A1', 'haute', 'nom@exemple')$q$, '23514',
  'acteur qui ressemble à une adresse');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO alerte (id, tenant_id, regle, gravite)
  VALUES (gen_random_uuid(), '11111111-1111-4111-8111-111111111111', 'A1', 'haute')$q$, '42501',
  'api n''écrit pas d''alerte');
SELECT pg_temp.expect_fail('postgres', '11111111-1111-4111-8111-111111111111', $q$UPDATE alerte SET gravite = 'basse'$q$,
  '42501', 'alerte modifiée (trigger)');
DO $$ BEGIN
  IF pg_temp.visible('api_app', '11111111-1111-4111-8111-111111111111', 'SELECT count(*) FROM alerte') <> 1
     OR pg_temp.visible('api_app', '22222222-2222-4222-8222-222222222222', 'SELECT count(*) FROM alerte') <> 0 THEN
    RAISE EXCEPTION 'ECHEC : alerte visible hors de son tenant';
  END IF;
  RAISE NOTICE 'ok   alertes : écrites par le service d''audit, lues dans leur tenant seulement';
END $$;

-- ============ Paramètres ============
SELECT pg_temp.run('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO parametre (tenant_id, cle, valeur, modifie_par)
  VALUES ('11111111-1111-4111-8111-111111111111', 'emission.degradee.seuil_a4', '3', gen_random_uuid())$q$);
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO parametre (tenant_id, cle, valeur, modifie_par)
  VALUES ('11111111-1111-4111-8111-111111111111', 'cle.libre', '3', gen_random_uuid())$q$, '23514', 'clé hors liste');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE parametre SET valeur = '0' WHERE cle = 'emission.degradee.seuil_a4'$q$, '23514', 'valeur hors bornes');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  UPDATE parametre SET valeur = '3; DROP TABLE image' WHERE cle = 'emission.degradee.seuil_a4'$q$, '23514',
  'valeur non numérique');
SELECT pg_temp.expect_fail('api_app', '11111111-1111-4111-8111-111111111111', $q$
  INSERT INTO parametre (tenant_id, cle, valeur, modifie_par)
  VALUES ('11111111-1111-4111-8111-111111111111', 'import.taille_max_octets', '83886081', gen_random_uuid())$q$,
  '23514', 'taille d''import au-delà de 80 Mio');

DO $$ BEGIN RAISE NOTICE 'TOUS LES TESTS DES REGISTRES METIER SONT PASSES'; END $$;
