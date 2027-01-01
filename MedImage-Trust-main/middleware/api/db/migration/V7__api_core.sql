-- =============================================================================
-- MedImage-Trust : données métier d'api, partie 1 (établissement, clés, images,
-- RONI, annuaire, protocoles, habilitations, traitements). PostgreSQL 18.
-- Voir middleware/api/docs/schema.md.
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations (scripts/prod/activate.sh), jamais
-- à la main. Transaction : celle de Flyway (group=true). Une migration publiée sur main
-- ne change plus jamais. Rôles : middleware/db/roles.conf, créés AVANT cette migration
-- par scripts/prod/bootstrap-postgres.sh.
--
-- Règles communes à toutes les tables :
--   - tenant_id non nul, jamais la plateforme ; clés étrangères composées
--     (tenant_id, id) : une ligne ne peut pas désigner l'objet d'un autre tenant ;
--   - sécurité au niveau des lignes ENABLE + FORCE (medimage_current_tenant()) ;
--   - propriétaire api_owner (NOLOGIN). api_app (WildFly) : aucun DDL, aucun DELETE,
--     droits par colonne. api_admin (outils) : données de référence seulement ;
--   - aucune donnée de santé ni métadonnée DICOM identifiante : identifiants
--     techniques, empreintes, dimensions et modalité seulement.
-- =============================================================================

DO $$
DECLARE r TEXT;
BEGIN
  IF to_regclass('public.tenant') IS NULL OR to_regclass('public.account') IS NULL THEN
    RAISE EXCEPTION 'V7__api_core : migrations V1 à V6 absentes' USING ERRCODE = '55000';
  END IF;
  FOREACH r IN ARRAY ARRAY['api_owner', 'api_app', 'api_admin'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I NOLOGIN', r);   -- tests ; en production, déjà créé (roles.conf)
    END IF;
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 1. Établissement : numéro d'émetteur (issuerId de W, 4 octets) et politique.
-- ---------------------------------------------------------------------------
CREATE SEQUENCE tenant_issuer_seq AS INTEGER MINVALUE 1 NO CYCLE;

CREATE TABLE tenant_issuer (
  tenant_id UUID    PRIMARY KEY REFERENCES tenant (id),
  issuer_id INTEGER NOT NULL UNIQUE CHECK (issuer_id >= 1),
  label     TEXT    NOT NULL CHECK (label ~ '^[^[:cntrl:]]{1,128}$'),
  CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000')
);
COMMENT ON TABLE tenant_issuer IS
  'Établissement émetteur : numéro porté par W (issuerId), unique sur la plateforme, et nom affiché aux destinataires.';

CREATE TABLE tenant_policy (
  tenant_id                 UUID        PRIMARY KEY REFERENCES tenant_issuer (tenant_id),
  degraded_emission_allowed BOOLEAN     NOT NULL DEFAULT false,
  updated_at                TIMESTAMPTZ NOT NULL DEFAULT now()
);
COMMENT ON TABLE tenant_policy IS
  'Politique de l''établissement. Aucune ligne : tout est refusé (échec fermé).';

-- ---------------------------------------------------------------------------
-- 2. Clés. kek_key : numéros de KEK (kid), uniques sur la plateforme, un seul
--    actif par tenant. La KEK elle-même est dans le magasin Elytron, jamais ici.
--    signing_key : clés publiques dérivées de la KEK du même kid (signature de W,
--    ancrage du journal).
-- ---------------------------------------------------------------------------
CREATE SEQUENCE kek_kid_seq AS INTEGER MINVALUE 1 MAXVALUE 65535 NO CYCLE;

CREATE TABLE kek_key (
  kid        INTEGER     PRIMARY KEY CHECK (kid BETWEEN 1 AND 65535),
  tenant_id  UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  status     TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  retired_at TIMESTAMPTZ,
  UNIQUE (tenant_id, kid),
  CHECK ((status = 'retired') = (retired_at IS NOT NULL))
);
CREATE UNIQUE INDEX kek_key_one_active ON kek_key (tenant_id) WHERE status = 'active';
COMMENT ON TABLE kek_key IS
  'Numéros de KEK par tenant (aucun octet de clé). Un kid retiré reste lisible : anciens fichiers et anciennes copies.';

CREATE TABLE signing_key (
  kid               INTEGER     NOT NULL,
  usage             TEXT        NOT NULL CHECK (usage IN ('signature_w', 'ancrage_journal')),
  tenant_id         UUID        NOT NULL,
  public_key        BYTEA       NOT NULL CHECK (length(public_key) = 32),
  valid_from        TIMESTAMPTZ NOT NULL,
  valid_to          TIMESTAMPTZ,
  revoked_at        TIMESTAMPTZ,
  revocation_reason TEXT        CHECK (revocation_reason IN ('compromission', 'perte_de_controle', 'erreur_enregistrement', 'autre')),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (kid, usage),
  UNIQUE (usage, public_key),
  FOREIGN KEY (tenant_id, kid) REFERENCES kek_key (tenant_id, kid),
  CHECK (valid_to IS NULL OR valid_to >= valid_from),
  CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL))
);
COMMENT ON TABLE signing_key IS
  'Registre des clés publiques Ed25519. Révocation définitive, datée par la base (jamais par l''appelant).';

-- La révocation est définitive et sa date vient de la base ; une fin de validité ne peut qu'être posée ou avancée.
CREATE FUNCTION signing_key_check_update() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF (NEW.kid, NEW.usage, NEW.tenant_id, NEW.public_key, NEW.valid_from, NEW.created_at)
     IS DISTINCT FROM (OLD.kid, OLD.usage, OLD.tenant_id, OLD.public_key, OLD.valid_from, OLD.created_at) THEN
    RAISE EXCEPTION 'signing_key : seules la fin de validite et la revocation changent' USING ERRCODE = '42501';
  END IF;
  IF OLD.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'signing_key : cle deja revoquee' USING ERRCODE = '42501';
  END IF;
  IF OLD.valid_to IS NOT NULL AND (NEW.valid_to IS NULL OR NEW.valid_to > OLD.valid_to) THEN
    RAISE EXCEPTION 'signing_key : une fin de validite ne se prolonge pas' USING ERRCODE = '42501';
  END IF;
  IF NEW.revocation_reason IS NOT NULL THEN
    NEW.revoked_at := now();
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER signing_key_update_guard BEFORE UPDATE ON signing_key
  FOR EACH ROW EXECUTE FUNCTION signing_key_check_update();

-- ---------------------------------------------------------------------------
-- 3. Images importées et décision sur la RONI.
-- ---------------------------------------------------------------------------
CREATE TABLE image (
  id                   UUID        PRIMARY KEY,
  tenant_id            UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  case_ref             UUID        NOT NULL UNIQUE,          -- référence de dossier opaque (jeton S), tirée à l'import
  file_id              UUID        NOT NULL UNIQUE,          -- nom du fichier chiffré
  kek_kid              INTEGER     NOT NULL,
  sha256               BYTEA       NOT NULL CHECK (length(sha256) = 32),
  size_bytes           BIGINT      NOT NULL CHECK (size_bytes BETWEEN 1 AND 83886080),
  modality             TEXT        NOT NULL CHECK (modality IN ('CR', 'DX', 'CT', 'MR', 'MG')),
  pixel_rows           INTEGER     NOT NULL CHECK (pixel_rows BETWEEN 1 AND 8192),
  pixel_cols           INTEGER     NOT NULL CHECK (pixel_cols BETWEEN 1 AND 8192),
  bits_stored          SMALLINT    NOT NULL CHECK (bits_stored BETWEEN 8 AND 16),
  pixel_representation SMALLINT    NOT NULL CHECK (pixel_representation IN (0, 1)),
  state                TEXT        NOT NULL DEFAULT 'analyse_en_cours'
                         CHECK (state IN ('analyse_en_cours', 'roni_proposee', 'marquable', 'non_marquable')),
  not_markable_reason  TEXT        CHECK (not_markable_reason IN (
                         'profil_non_pris_en_charge', 'annotation_incrustee', 'overlay_present', 'capacite_insuffisante',
                         'roi_insuffisante', 'roni_refusee', 'controle_copie_echec')),
  roni_mask_sha256     BYTEA       CHECK (length(roni_mask_sha256) = 32),
  roni_blocks          INTEGER     CHECK (roni_blocks >= 290),
  roni_profile_version SMALLINT    CHECK (roni_profile_version >= 1),
  imported_by          UUID        NOT NULL,
  imported_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, kek_kid) REFERENCES kek_key (tenant_id, kid),
  CHECK (pixel_rows::bigint * pixel_cols <= 36000000),
  CHECK ((state = 'non_marquable') = (not_markable_reason IS NOT NULL)),
  CHECK (num_nulls(roni_mask_sha256, roni_blocks, roni_profile_version) IN (0, 3)),
  CHECK (state NOT IN ('roni_proposee', 'marquable') OR roni_mask_sha256 IS NOT NULL)
);
CREATE INDEX image_recent ON image (tenant_id, imported_at DESC, id);
COMMENT ON TABLE image IS
  'Images importées. Original chiffré hors base (file_id) ; aucun nom de fichier ni attribut DICOM identifiant.';

CREATE TABLE roni_decision (
  id              UUID        PRIMARY KEY,
  tenant_id       UUID        NOT NULL,
  image_id        UUID        NOT NULL,
  mask_sha256     BYTEA       NOT NULL CHECK (length(mask_sha256) = 32),
  profile_version SMALLINT    NOT NULL CHECK (profile_version >= 1),
  decision        TEXT        NOT NULL CHECK (decision IN ('valider', 'refuser')),
  reason          TEXT        CHECK (reason IN ('zone_utile_couverte', 'masque_incorrect', 'texte_incruste',
                                                'qualite_insuffisante', 'autre')),
  no_burned_text  BOOLEAN     NOT NULL,                      -- attestation : aucun texte incrusté dans les pixels
  decided_by      UUID        NOT NULL,
  decided_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, image_id),                              -- une seule décision par image
  FOREIGN KEY (tenant_id, image_id) REFERENCES image (tenant_id, id),
  CHECK ((decision = 'refuser') = (reason IS NOT NULL)),
  CHECK (decision = 'refuser' OR no_burned_text)
);
COMMENT ON TABLE roni_decision IS
  'Validation ou refus du masque RONI par une personne (SEC-M02). Ajout seul, une décision par image.';

-- États d'une image : jamais de retour en arrière, et « marquable » exige la validation du masque enregistré.
CREATE FUNCTION image_check_update() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NOT (NEW.state = OLD.state
          OR (OLD.state = 'analyse_en_cours' AND NEW.state IN ('roni_proposee', 'non_marquable'))
          OR (OLD.state = 'roni_proposee' AND NEW.state IN ('marquable', 'non_marquable'))
          OR (OLD.state = 'marquable' AND NEW.state = 'non_marquable')) THEN
    RAISE EXCEPTION 'image : changement d''etat interdit' USING ERRCODE = '23514';
  END IF;
  IF OLD.state <> 'analyse_en_cours'
     AND (NEW.roni_mask_sha256, NEW.roni_blocks, NEW.roni_profile_version)
         IS DISTINCT FROM (OLD.roni_mask_sha256, OLD.roni_blocks, OLD.roni_profile_version) THEN
    RAISE EXCEPTION 'image : masque deja propose' USING ERRCODE = '23514';
  END IF;
  IF NEW.state = 'marquable' AND OLD.state <> 'marquable' AND NOT EXISTS (
       SELECT 1 FROM public.roni_decision d
        WHERE d.tenant_id = NEW.tenant_id AND d.image_id = NEW.id AND d.decision = 'valider'
          AND d.mask_sha256 = NEW.roni_mask_sha256 AND d.profile_version = NEW.roni_profile_version) THEN
    RAISE EXCEPTION 'image : masque non valide par une personne' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER image_update_guard BEFORE UPDATE ON image
  FOR EACH ROW EXECUTE FUNCTION image_check_update();
CREATE FUNCTION image_check_insert() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF NEW.state NOT IN ('analyse_en_cours', 'non_marquable') THEN
    RAISE EXCEPTION 'image : etat initial interdit' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER image_insert_guard BEFORE INSERT ON image
  FOR EACH ROW EXECUTE FUNCTION image_check_insert();

-- ---------------------------------------------------------------------------
-- 4. Données de référence, gérées par l'outil en ligne de commande (api_admin).
--    Un destinataire est un compte existant, du même établissement ou d'un autre.
-- ---------------------------------------------------------------------------
GRANT REFERENCES ON account TO api_owner;
CREATE TABLE recipient (
  id                  UUID        PRIMARY KEY,
  tenant_id           UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  label               TEXT        NOT NULL CHECK (label ~ '^[^[:cntrl:]]{1,128}$'),
  institution         TEXT        NOT NULL CHECK (institution ~ '^[^[:cntrl:]]{1,128}$'),
  flow                TEXT        NOT NULL CHECK (flow IN ('clinique', 'recherche')),
  recipient_tenant_id UUID        NOT NULL,
  recipient_subject   UUID        NOT NULL,
  active              BOOLEAN     NOT NULL DEFAULT true,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, recipient_tenant_id, recipient_subject, flow),
  FOREIGN KEY (recipient_tenant_id, recipient_subject) REFERENCES account (tenant_id, id)
);
COMMENT ON TABLE recipient IS 'Annuaire des destinataires d''un établissement (libellés pseudonymes).';

CREATE TABLE protocol (
  id            UUID        PRIMARY KEY,
  tenant_id     UUID        NOT NULL,
  label         TEXT        NOT NULL CHECK (label ~ '^[^[:cntrl:]]{1,128}$'),
  laboratory_id UUID        NOT NULL,
  token_allowed BOOLEAN     NOT NULL DEFAULT false,          -- jeton S inséré seulement si le protocole l'autorise (RM02)
  active        BOOLEAN     NOT NULL DEFAULT true,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, laboratory_id) REFERENCES recipient (tenant_id, id)
);
COMMENT ON TABLE protocol IS 'Protocoles de recherche autorisés, chacun lié à un laboratoire destinataire.';

CREATE TABLE capability (
  tenant_id  UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  subject    UUID        NOT NULL,
  capability TEXT        NOT NULL CHECK (capability IN ('export_recherche', 'extraction_lien')),
  active     BOOLEAN     NOT NULL DEFAULT true,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, subject, capability),
  FOREIGN KEY (tenant_id, subject) REFERENCES account (tenant_id, id)
);
COMMENT ON TABLE capability IS 'Habilitations nominatives, en plus du rôle (export de recherche, extraction du lien).';

-- ---------------------------------------------------------------------------
-- 5. Traitements asynchrones. Un traitement en cours après deadline_at est tenu
--    pour échoué par l'application (arrêt du serveur pendant le calcul).
-- ---------------------------------------------------------------------------
CREATE TABLE processing_job (
  id          UUID        PRIMARY KEY,
  tenant_id   UUID        NOT NULL REFERENCES tenant_issuer (tenant_id),
  kind        TEXT        NOT NULL CHECK (kind IN ('analyse_image', 'emission', 'export_recherche', 'verification',
                                                   'extraction', 'analyse_fuite')),
  subject     UUID        NOT NULL,                          -- demandeur, seul à pouvoir lire le résultat
  target_id   UUID,
  state       TEXT        NOT NULL DEFAULT 'en_cours' CHECK (state IN ('en_cours', 'termine', 'echec')),
  reason      TEXT        CHECK (reason ~ '^[a-z_]{1,40}$'),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  deadline_at TIMESTAMPTZ NOT NULL,
  finished_at TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  CHECK (deadline_at > created_at),
  CHECK ((state = 'en_cours') = (finished_at IS NULL)),
  CHECK (state <> 'echec' OR reason IS NOT NULL)
);
COMMENT ON TABLE processing_job IS 'Suivi des traitements d''image (SEC-R02) : état et motif codé, aucune donnée d''image.';

CREATE FUNCTION processing_job_check_update() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF OLD.state <> 'en_cours' THEN
    RAISE EXCEPTION 'processing_job : traitement deja termine' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER processing_job_update_guard BEFORE UPDATE ON processing_job
  FOR EACH ROW EXECUTE FUNCTION processing_job_check_update();

-- Tables en ajout seul : UPDATE, DELETE et TRUNCATE refusés à tout rôle.
CREATE FUNCTION api_forbid_change() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  RAISE EXCEPTION '% est en ajout seul : % interdit', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END
$$;
CREATE TRIGGER roni_decision_no_change BEFORE UPDATE OR DELETE ON roni_decision
  FOR EACH ROW EXECUTE FUNCTION api_forbid_change();
CREATE TRIGGER roni_decision_no_truncate BEFORE TRUNCATE ON roni_decision
  FOR EACH STATEMENT EXECUTE FUNCTION api_forbid_change();

-- ---------------------------------------------------------------------------
-- 6. Fonctions étroites.
-- ---------------------------------------------------------------------------
-- Clé publique d'un kid, quel que soit l'établissement signataire : vérifier une copie reçue exige la clé publique
-- d'un autre tenant. Une ligne au plus, par kid exact ; ni identifiant de tenant, ni liste.
CREATE FUNCTION signing_key_lookup(p_kid INTEGER)
RETURNS TABLE (kid INTEGER, issuer_id INTEGER, public_key BYTEA, valid_from TIMESTAMPTZ, valid_to TIMESTAMPTZ,
               revoked_at TIMESTAMPTZ)
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT k.kid, i.issuer_id, k.public_key, k.valid_from, k.valid_to, k.revoked_at
    FROM public.signing_key k JOIN public.tenant_issuer i ON i.tenant_id = k.tenant_id
   WHERE k.kid = p_kid AND k.usage = 'signature_w'
$$;

-- Genèse de la chaîne d'audit du tenant de SESSION : zéros pour la chaîne historique (tenant.legacy_chain), genèse du
-- tenant sinon (constat 55). app_role n'a aucun droit sur la table tenant.
CREATE FUNCTION audit_chain_genesis() RETURNS BYTEA
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT CASE WHEN t.legacy_chain THEN decode(repeat('00', 32), 'hex') ELSE public.audit_genesis(t.id) END
    FROM public.tenant t WHERE t.id = public.medimage_current_tenant()
$$;

-- ---------------------------------------------------------------------------
-- 7. Sécurité au niveau des lignes : ENABLE + FORCE, tenant de session.
-- ---------------------------------------------------------------------------
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_issuer', 'tenant_policy', 'kek_key', 'signing_key', 'image', 'roni_decision',
                           'recipient', 'protocol', 'capability', 'processing_job'] LOOP
    EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON public.%I USING (tenant_id = public.medimage_current_tenant()) '
                   'WITH CHECK (tenant_id = public.medimage_current_tenant())', t || '_tenant', t);
  END LOOP;
END
$$;
-- Lecture du registre des clés publiques par signing_key_lookup() seulement : api_owner est NOLOGIN et aucun compte de
-- l'application n'en est membre.
CREATE POLICY signing_key_lookup ON signing_key FOR SELECT TO api_owner USING (true);
CREATE POLICY tenant_issuer_lookup ON tenant_issuer FOR SELECT TO api_owner USING (true);

-- ---------------------------------------------------------------------------
-- 8. Droits.
-- ---------------------------------------------------------------------------
REVOKE ALL ON SEQUENCE tenant_issuer_seq, kek_kid_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION signing_key_lookup(INTEGER), audit_chain_genesis() FROM PUBLIC;

-- api (WildFly) : aucun DELETE ; dates écrites par la base (non accordées à l'insertion).
GRANT SELECT ON tenant_issuer, tenant_policy, kek_key, signing_key, recipient, protocol, capability TO api_app;
GRANT SELECT ON image, roni_decision, processing_job TO api_app;
GRANT INSERT (id, tenant_id, case_ref, file_id, kek_kid, sha256, size_bytes, modality, pixel_rows, pixel_cols,
              bits_stored, pixel_representation, state, not_markable_reason, imported_by) ON image TO api_app;
GRANT UPDATE (state, not_markable_reason, roni_mask_sha256, roni_blocks, roni_profile_version) ON image TO api_app;
GRANT INSERT (id, tenant_id, image_id, mask_sha256, profile_version, decision, reason, no_burned_text, decided_by)
  ON roni_decision TO api_app;
GRANT INSERT (id, tenant_id, kind, subject, target_id, deadline_at) ON processing_job TO api_app;
GRANT UPDATE (state, reason, finished_at) ON processing_job TO api_app;
GRANT EXECUTE ON FUNCTION signing_key_lookup(INTEGER) TO api_app, api_admin;
GRANT EXECUTE ON FUNCTION audit_chain_genesis() TO app_role, audit_maint_role;

-- Outils d'administration : données de référence, jamais les images ni les décisions.
GRANT USAGE ON SEQUENCE tenant_issuer_seq, kek_kid_seq TO api_admin;
GRANT SELECT ON tenant_issuer, tenant_policy, kek_key, signing_key, recipient, protocol, capability TO api_admin;
GRANT SELECT (id, name, status) ON tenant TO api_admin;
GRANT INSERT (tenant_id, issuer_id, label), UPDATE (label) ON tenant_issuer TO api_admin;
GRANT INSERT (tenant_id, degraded_emission_allowed), UPDATE (degraded_emission_allowed, updated_at)
  ON tenant_policy TO api_admin;
GRANT INSERT (kid, tenant_id, status), UPDATE (status, retired_at) ON kek_key TO api_admin;
GRANT INSERT (kid, usage, tenant_id, public_key, valid_from), UPDATE (valid_to) ON signing_key TO api_admin;
GRANT INSERT (id, tenant_id, label, institution, flow, recipient_tenant_id, recipient_subject, active),
      UPDATE (label, institution, active) ON recipient TO api_admin;
GRANT INSERT (id, tenant_id, label, laboratory_id, token_allowed, active), UPDATE (label, token_allowed, active)
  ON protocol TO api_admin;
GRANT INSERT (tenant_id, subject, capability, active), UPDATE (active, updated_at) ON capability TO api_admin;

-- ---------------------------------------------------------------------------
-- 9. Propriété : api_owner, sans connexion.
-- ---------------------------------------------------------------------------
GRANT REFERENCES ON tenant TO api_owner;
ALTER SEQUENCE tenant_issuer_seq OWNER TO api_owner;
ALTER SEQUENCE kek_kid_seq       OWNER TO api_owner;
ALTER TABLE tenant_issuer  OWNER TO api_owner;
ALTER TABLE tenant_policy  OWNER TO api_owner;
ALTER TABLE kek_key        OWNER TO api_owner;
ALTER TABLE signing_key    OWNER TO api_owner;
ALTER TABLE image          OWNER TO api_owner;
ALTER TABLE roni_decision  OWNER TO api_owner;
ALTER TABLE recipient      OWNER TO api_owner;
ALTER TABLE protocol       OWNER TO api_owner;
ALTER TABLE capability     OWNER TO api_owner;
ALTER TABLE processing_job OWNER TO api_owner;
ALTER FUNCTION signing_key_check_update()    OWNER TO api_owner;
ALTER FUNCTION image_check_insert()          OWNER TO api_owner;
ALTER FUNCTION image_check_update()          OWNER TO api_owner;
ALTER FUNCTION processing_job_check_update() OWNER TO api_owner;
ALTER FUNCTION api_forbid_change()           OWNER TO api_owner;
ALTER FUNCTION signing_key_lookup(INTEGER)   OWNER TO api_owner;
ALTER FUNCTION audit_chain_genesis()         OWNER TO platform_owner;
