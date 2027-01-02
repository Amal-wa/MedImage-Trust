-- =============================================================================
-- MedImage-Trust : copie non marquée, règle par cause. Après V20__operational_alerts.sql. PostgreSQL 18.
-- Exigences RM05, AC09, F09. Voir middleware/api/docs/emission.md.
--
--   1. nouvelle cause « marquage_impossible » : essai de marquage en échec à l'import ;
--   2. unmarked_copy_rule() : règle d'une cause, la même que tn.medimagetrust.api.emission.UnmarkedCopyRule (comparées
--      par UnmarkedCopyRulePostgresTest) ;
--   3. emission_check_insert() applique cette règle : motif et réglage, ou attestation « aucun texte visible » ;
--   4. deposit_reception() écrit l'attestation au journal, avec son auteur.
--
-- Inchangé : accord explicite à chaque demande, alertes, refus possible par l'établissement destinataire, recherche
-- toujours refusée. Aucun réglage enregistré, aucune image ni aucune copie déjà émise n'est modifié.
--
-- Version précédente du code (retour arrière) : elle n'envoie pas l'attestation. Ses copies non marquées sont alors
-- refusées par la base (échec fermé) ; ses copies marquées et ses exports de recherche ne changent pas.
--
-- Migration Flyway, appliquée par le déploiement (scripts/prod/activate.sh), jamais à la
-- main. Une migration publiée sur main ne change plus jamais.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.server_error_minute') IS NULL THEN
    RAISE EXCEPTION 'V21__copie_non_marquee_par_cause : V20__operational_alerts.sql absente' USING ERRCODE = '55000';
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Cause de plus dans la liste fermée. La nouvelle liste contient l'ancienne : toutes les lignes restent valides.
-- ---------------------------------------------------------------------------
ALTER TABLE image DROP CONSTRAINT image_not_markable_reason_check;
ALTER TABLE image ADD CONSTRAINT image_not_markable_reason_check CHECK (not_markable_reason IN (
                         'profil_non_pris_en_charge', 'annotation_incrustee', 'overlay_present', 'capacite_insuffisante',
                         'roi_insuffisante', 'roni_refusee', 'controle_copie_echec', 'marquage_impossible'));

-- ---------------------------------------------------------------------------
-- 2. Règle d'une cause : 'permise' (avec l'attestation), 'reglage' (réglage de l'établissement et motif), 'interdite'.
--    Listes fermées : une cause absente ou inconnue est interdite.
-- ---------------------------------------------------------------------------
CREATE FUNCTION unmarked_copy_rule(p_cause TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, public
AS $$
  SELECT CASE
    WHEN p_cause IN ('capacite_insuffisante', 'marquage_impossible') THEN 'permise'
    WHEN p_cause IN ('annotation_incrustee', 'overlay_present', 'roi_insuffisante', 'roni_refusee') THEN 'reglage'
    ELSE 'interdite' END
$$;
REVOKE ALL ON FUNCTION unmarked_copy_rule(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION unmarked_copy_rule(TEXT) TO api_app;
ALTER FUNCTION unmarked_copy_rule(TEXT) OWNER TO api_owner;

-- ---------------------------------------------------------------------------
-- 3. Registre. L'attestation existe déjà pour la recherche (V10) ; elle vaut aussi pour une copie non marquée sans motif.
--    NOT VALID : toute nouvelle ligne est contrôlée ; les copies déjà émises ne changent pas.
-- ---------------------------------------------------------------------------
ALTER TABLE emission DROP CONSTRAINT emission_attested_check;
ALTER TABLE emission ADD CONSTRAINT emission_attested_check
  CHECK (burned_text_attested = (flow = 'recherche' OR (degraded AND unmarked_reason IS NULL))) NOT VALID;
COMMENT ON COLUMN emission.burned_text_attested IS
  'Attestation du demandeur (requested_by) : aucun identifiant incrusté (recherche, SEC-M05), ou aucun texte visible (copie non marquée, RM05).';
COMMENT ON COLUMN emission.unmarked_reason IS
  'Motif d''une copie non marquée qui exige le réglage de l''établissement ; absent de toute autre copie.';
COMMENT ON COLUMN tenant_policy.burned_in_emission_allowed IS
  'Copie non marquée permise, avec un motif, pour les causes « reglage » de unmarked_copy_rule(), en plus de degraded_emission_allowed.';
COMMENT ON COLUMN tenant_policy.degraded_emission_allowed IS
  'Copie non marquée permise en flux clinique, selon la cause (unmarked_copy_rule, RM05) ; vrai à la déclaration de l''établissement.';

-- Même fonction que V10, sauf la branche d'une copie non marquée.
CREATE OR REPLACE FUNCTION emission_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_token BOOLEAN;
  v_rule TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM public.recipient r
                  WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.recipient_id AND r.active AND r.flow = NEW.flow) THEN
    RAISE EXCEPTION 'emission : destinataire refuse' USING ERRCODE = '23514';
  END IF;
  IF NEW.protocol_id IS NOT NULL THEN
    SELECT p.token_allowed INTO v_token FROM public.protocol p
     WHERE p.tenant_id = NEW.tenant_id AND p.id = NEW.protocol_id AND p.active AND p.laboratory_id = NEW.recipient_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'emission : protocole refuse' USING ERRCODE = '23514';
    END IF;
    IF NOT v_token AND NEW.token_version <> 0 THEN
      RAISE EXCEPTION 'emission : jeton non autorise par le protocole' USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.flow = 'recherche' AND NOT EXISTS (
       SELECT 1 FROM public.capability c
        WHERE c.tenant_id = NEW.tenant_id AND c.subject = NEW.requested_by AND c.capability = 'export_recherche' AND c.active) THEN
    RAISE EXCEPTION 'emission : habilitation absente' USING ERRCODE = '23514';
  END IF;
  IF NEW.degraded THEN
    IF NOT EXISTS (SELECT 1 FROM public.tenant_policy p
                    WHERE p.tenant_id = NEW.tenant_id AND p.degraded_emission_allowed) THEN
      RAISE EXCEPTION 'emission : mode degrade interdit par la politique' USING ERRCODE = '23514';
    END IF;
    SELECT public.unmarked_copy_rule(i.not_markable_reason) INTO v_rule FROM public.image i
     WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.image_id AND i.state = 'non_marquable';
    -- Aucune ligne (image marquable ou pas encore analysée) : v_rule est NULL, donc refusé.
    IF v_rule IS NULL OR v_rule NOT IN ('permise', 'reglage') THEN
      RAISE EXCEPTION 'emission : cause non permise, copie non marquee interdite' USING ERRCODE = '23514';
    END IF;
    IF v_rule = 'permise' AND EXISTS (SELECT 1 FROM public.roni_decision d
         WHERE d.tenant_id = NEW.tenant_id AND d.image_id = NEW.image_id AND d.reason = 'texte_incruste') THEN
      v_rule := 'reglage';   -- une personne a vu du texte : aucune attestation ne l'efface
    END IF;
    IF v_rule = 'reglage' THEN
      IF NEW.unmarked_reason IS NULL OR NOT EXISTS (
           SELECT 1 FROM public.tenant_policy p WHERE p.tenant_id = NEW.tenant_id AND p.burned_in_emission_allowed) THEN
        RAISE EXCEPTION 'emission : reglage ou motif absent, copie non marquee interdite' USING ERRCODE = '23514';
      END IF;
    ELSIF NEW.unmarked_reason IS NOT NULL THEN
      RAISE EXCEPTION 'emission : motif sans objet pour cette cause' USING ERRCODE = '23514';
    ELSIF NEW.burned_text_attested IS NOT TRUE THEN
      RAISE EXCEPTION 'emission : attestation absente' USING ERRCODE = '23514';
    END IF;
  ELSIF NOT EXISTS (SELECT 1 FROM public.image i
                     WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.image_id AND i.state = 'marquable') THEN
    RAISE EXCEPTION 'emission : image non marquable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;

-- ---------------------------------------------------------------------------
-- 4. Dépôt. Même fonction que V10, plus l'attestation d'une copie non marquée, inscrite chez l'émetteur avec son auteur.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION deposit_reception(p_emission UUID, p_corr TEXT, p_file UUID, p_kid INTEGER) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  sender     UUID := public.medimage_current_tenant();
  e          RECORD;
  k          INTEGER;
  v_type     TEXT;
  v_resource TEXT;
BEGIN
  -- Lignes du tenant de session seulement : chaque lecture filtre sur sender ou sur le destinataire de l'annuaire.
  SELECT m.id, m.flow, m.degraded, m.file_id, m.copy_sha256, m.requested_by, m.unmarked_reason,
         m.burned_text_attested,
         r.recipient_tenant_id AS target, r.recipient_subject AS subject, i.modality, s.label
    INTO e
    FROM public.emission m
    JOIN public.recipient r     ON r.tenant_id = m.tenant_id AND r.id = m.recipient_id AND r.active
    JOIN public.image i         ON i.tenant_id = m.tenant_id AND i.id = m.image_id
    JOIN public.tenant_issuer s ON s.tenant_id = m.tenant_id
   WHERE m.id = p_emission AND m.tenant_id = sender;
  IF NOT FOUND
     OR p_corr IS NULL OR p_corr !~ '^[A-Za-z0-9-]{1,64}$'
     OR p_file IS NULL OR p_file = e.file_id
     OR (SELECT count(*) FROM public.tenant t WHERE t.id IN (sender, e.target) AND t.status = 'active')
        <> (CASE WHEN sender = e.target THEN 1 ELSE 2 END)
     OR (sender <> e.target AND NOT EXISTS (
           SELECT 1 FROM public.tenant_exchange x
            WHERE x.tenant_id = sender AND x.recipient_tenant_id = e.target AND x.flow = e.flow AND x.active))
     OR NOT EXISTS (SELECT 1 FROM public.kek_key a
                     WHERE a.tenant_id = e.target AND a.kid = p_kid AND a.status = 'active') THEN
    RAISE EXCEPTION 'deposit_reception : depot refuse' USING ERRCODE = '42501';
  END IF;
  IF e.degraded AND EXISTS (SELECT 1 FROM public.tenant_policy p
                             WHERE p.tenant_id = e.target AND p.reject_unmarked_copies) THEN
    RAISE EXCEPTION 'deposit_reception : copie non marquee refusee par le destinataire' USING ERRCODE = 'MT001';
  END IF;

  -- Verrous des deux chaînes d'audit, toujours dans le même ordre : deux dépôts croisés (A vers B, B vers A) ne se
  -- bloquent pas. L'appelant n'écrit aucun événement d'audit dans la même transaction avant cet appel.
  FOR k IN SELECT DISTINCT hashtext('medimage.audit_log:' || t::text) FROM unnest(ARRAY[sender, e.target]) t ORDER BY 1 LOOP
    PERFORM pg_advisory_xact_lock(k);
  END LOOP;

  PERFORM set_config('medimage.tenant_id', e.target::text, true);
  INSERT INTO public.reception (emission_id, tenant_id, recipient_subject, sender_label, flow, modality, degraded,
                                file_id, kek_kid, copy_sha256)
  VALUES (e.id, e.target, e.subject, e.label, e.flow, e.modality, e.degraded, p_file, p_kid, e.copy_sha256);
  PERFORM set_config('medimage.tenant_id', sender::text, true);

  v_type := CASE WHEN e.degraded THEN 'COPY_ISSUED_DEGRADED' WHEN e.flow = 'recherche' THEN 'RESEARCH_EXPORT'
                 ELSE 'COPY_ISSUED' END;
  v_resource := 'EMISSION:' || e.id::text || CASE WHEN e.unmarked_reason IS NOT NULL THEN ':' || e.unmarked_reason
                                                  WHEN e.burned_text_attested THEN ':atteste' ELSE '' END;
  PERFORM public.audit_append(sender, v_type, e.requested_by::text, v_resource, 'SUCCESS', p_corr);
  IF e.degraded THEN
    -- Alertes dans la même transaction : une copie dégradée ne peut pas exister sans elles.
    PERFORM public.audit_append(sender, 'ALERT_RAISED', 'system', 'DEGRADED_EMISSION', 'SUCCESS', p_corr);
  END IF;
  IF e.unmarked_reason IS NOT NULL THEN
    PERFORM public.audit_append(sender, 'ALERT_RAISED', 'system', 'A4', 'SUCCESS', p_corr);
  END IF;
  -- Chez le destinataire : ni compte, ni motif, ni corrélation de l'émetteur, seulement l'identifiant de la copie.
  PERFORM public.audit_append(e.target, v_type, 'system', 'RECEPTION:' || e.id::text, 'SUCCESS', '-');
END
$$;
