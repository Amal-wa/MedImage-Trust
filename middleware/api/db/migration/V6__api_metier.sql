-- =============================================================================
-- MedImage-Trust : registres métier d'api (images, RONI, émissions, copies reçues,
-- clés publiques, traitements, alertes, paramètres). Après V5__iam_multi_tenant.sql.
-- PostgreSQL 18. Voir middleware/README.md (« Multi-tenant ») et
-- middleware/api/docs/registres.md.
--
-- Migration Flyway (configuration commune : middleware/db/flyway.conf), appliquée par le
-- déploiement avec le rôle propriétaire des migrations, pendant la fenêtre de migration
-- (scripts/prod/db-window.sh), jamais à la main. Une migration publiée sur main ne change
-- plus jamais.
--
-- Règle de toute table métier (middleware/README.md, « Multi-tenant ») :
--   - tenant_id UUID NOT NULL REFERENCES tenant(id) ;
--   - sécurité au niveau des lignes ENABLE + FORCE, politique
--     tenant_id = medimage_current_tenant() (USING et WITH CHECK) ;
--   - entité Java @TenantId (package tn.medimagetrust.store) ;
--   - test SQL : db/test/003_api_metier_test.sql.
-- Clés primaires : UUID tirés par le serveur. Dates : TIMESTAMPTZ (UTC). Aucune valeur
-- DICOM en clair, aucun nom : identifiants opaques et condensats seulement.
-- Les CHECK reprennent les énumérations Java (tn.medimagetrust.store) et celles du
-- contrat (frontend/openapi/medimage.yaml) : ApiSchemaSyncTest le vérifie.
--
-- Propriétaire : api_owner (NOLOGIN). Droits :
--   - api_app (WAR api) : SELECT, INSERT, UPDATE de colonnes précises ; aucun DELETE ;
--   - audit_maint_role (service d'audit) : alertes ;
--   - iam_admin (outils serveur) : établissement et clés publiques propres.
-- 1. Rôles api_owner et api_app.
-- 2. Fonctions communes : refus de modification (ajout seul), genèse de la chaîne
--    d'audit d'un tenant (constat 55).
-- 3. Tables.
-- 4. Livraison d'une copie à un autre tenant : livrer_copie() (seule écriture
--    hors du tenant de session, voir middleware/api/docs/registres.md).
-- 5. Droits et propriétaires.
-- =============================================================================

DO $$
BEGIN
  IF to_regclass('public.tenant') IS NULL OR to_regclass('public.account') IS NULL
     OR NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'public.account'::regclass AND attname = 'tenant_id') THEN
    RAISE EXCEPTION 'V6__api_metier : V2 et V5 absentes' USING ERRCODE = '55000';
  END IF;
  IF to_regclass('public.image') IS NOT NULL THEN
    RAISE EXCEPTION 'V6__api_metier : déjà appliquée (table image présente)' USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'api_owner') THEN
    CREATE ROLE api_owner NOLOGIN;   -- propriétaire des tables métier, sans connexion
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'api_app') THEN
    CREATE ROLE api_app NOLOGIN;     -- WAR api : registres métier
  END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- 2. Fonctions communes.
-- ---------------------------------------------------------------------------

-- Ajout seul : UPDATE, DELETE et TRUNCATE refusés à toute session (y compris le propriétaire).
CREATE FUNCTION api_refuse_modification() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  RAISE EXCEPTION '% : table en ajout seul', TG_TABLE_NAME USING ERRCODE = '42501';
END
$$;

-- Genèse de la chaîne d'audit d'un tenant, lue dans le registre (illisible par app_role) : zéros pour la chaîne
-- historique du tenant par défaut (tenant.legacy_chain), audit_genesis(tenant) sinon. Tenant inconnu : erreur.
-- Constat 55 de docs/revue-coherence.md.
CREATE FUNCTION audit_chain_genesis(p_tenant UUID) RETURNS BYTEA
LANGUAGE plpgsql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  legacy BOOLEAN;
BEGIN
  SELECT t.legacy_chain INTO legacy FROM public.tenant t WHERE t.id = p_tenant;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'audit_chain_genesis : tenant inconnu' USING ERRCODE = '22023';
  END IF;
  IF legacy THEN
    RETURN pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex');
  END IF;
  RETURN public.audit_genesis(p_tenant);
END
$$;

-- ---------------------------------------------------------------------------
-- 3. Tables.
-- ---------------------------------------------------------------------------

-- Établissement du tenant : identifiant d'émetteur sur 32 bits (charge W, jeton S), unique sur la plateforme.
CREATE TABLE etablissement (
  tenant_id  UUID        PRIMARY KEY REFERENCES tenant (id),
  issuer_id  INTEGER     NOT NULL UNIQUE,
  libelle    TEXT        NOT NULL CHECK (libelle ~ '^[A-Za-z0-9][A-Za-z0-9 ._''-]{0,127}$'),
  cree_le    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000')
);

-- Originaux importés. Aucun attribut DICOM en clair : modalité, dimensions et profil de pixels seulement.
CREATE TABLE image (
  id                   UUID        PRIMARY KEY,
  tenant_id            UUID        NOT NULL REFERENCES tenant (id),
  sha256               BYTEA       NOT NULL CHECK (length(sha256) = 32),
  modalite             TEXT        NOT NULL CHECK (modalite IN ('CR','DX','CT','MR')),
  lignes               INTEGER     NOT NULL CHECK (lignes BETWEEN 1 AND 8192),
  colonnes             INTEGER     NOT NULL CHECK (colonnes BETWEEN 1 AND 8192),
  bits_stored          SMALLINT    NOT NULL CHECK (bits_stored BETWEEN 1 AND 16),
  pixel_representation SMALLINT    NOT NULL CHECK (pixel_representation IN (0, 1)),
  b_eff                SMALLINT    CHECK (b_eff IS NULL OR b_eff BETWEEN 1 AND 16),
  etat                 TEXT        NOT NULL CHECK (etat IN (
                         'analyse_en_cours','roni_proposee','marquable','non_marquable')),
  motif_non_marquable  TEXT        CHECK (motif_non_marquable IN (
                         'profil_non_pris_en_charge','annotation_incrustee','overlay_present','capacite_insuffisante',
                         'roi_insuffisante','roni_refusee','controle_copie_echec')),
  roni_blocs           INTEGER     CHECK (roni_blocs IS NULL OR roni_blocs >= 0),
  profil_version       SMALLINT    CHECK (profil_version IS NULL OR profil_version BETWEEN 1 AND 255),
  mask_digest          BYTEA       CHECK (mask_digest IS NULL OR length(mask_digest) = 32),
  kid_stockage         INTEGER     NOT NULL CHECK (kid_stockage BETWEEN 0 AND 65535),
  auteur               UUID        NOT NULL,
  importee_le          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK ((etat = 'non_marquable') = (motif_non_marquable IS NOT NULL))
);

-- Décisions sur la RONI proposée (ajout seul). La dernière décision fait foi.
CREATE TABLE decision_roni (
  id             UUID        PRIMARY KEY,
  tenant_id      UUID        NOT NULL REFERENCES tenant (id),
  image_id       UUID        NOT NULL,
  decision       TEXT        NOT NULL CHECK (decision IN ('valider','refuser')),
  motif          TEXT        CHECK (motif IS NULL OR (char_length(motif) BETWEEN 3 AND 500
                                    AND motif !~ '[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]')),
  validateur     UUID        NOT NULL,
  decidee_le     TIMESTAMPTZ NOT NULL DEFAULT now(),
  profil_version SMALLINT    NOT NULL CHECK (profil_version BETWEEN 1 AND 255),
  mask_digest    BYTEA       NOT NULL CHECK (length(mask_digest) = 32),
  FOREIGN KEY (tenant_id, image_id) REFERENCES image (tenant_id, id),
  CHECK ((decision = 'refuser') = (motif IS NOT NULL))
);
CREATE INDEX decision_roni_image ON decision_roni (tenant_id, image_id, decidee_le DESC);

-- Destinataires autorisés : compte d'un autre tenant (ou du même), par flux.
CREATE TABLE destinataire (
  id                    UUID        PRIMARY KEY,
  tenant_id             UUID        NOT NULL REFERENCES tenant (id),
  destinataire_tenant   UUID        NOT NULL REFERENCES tenant (id),
  destinataire_compte   UUID        NOT NULL,
  flux                  TEXT        NOT NULL CHECK (flux IN ('clinique','recherche')),
  libelle               TEXT        NOT NULL CHECK (libelle ~ '^[A-Za-z0-9][A-Za-z0-9 ._''-]{0,127}$'),
  etablissement_libelle TEXT        NOT NULL CHECK (etablissement_libelle ~ '^[A-Za-z0-9][A-Za-z0-9 ._''-]{0,127}$'),
  actif                 BOOLEAN     NOT NULL DEFAULT true,
  cree_le               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, destinataire_tenant, destinataire_compte, flux),
  CHECK (destinataire_tenant <> '00000000-0000-0000-0000-000000000000')
);

-- Registre des émissions (SEC06). Ajout seul, sauf l'état (en_cours → état final) et son motif.
CREATE TABLE emission (
  id               UUID        PRIMARY KEY,
  tenant_id        UUID        NOT NULL REFERENCES tenant (id),
  image_id         UUID        NOT NULL,
  destinataire_id  UUID        NOT NULL,
  flux             TEXT        NOT NULL CHECK (flux IN ('clinique','recherche')),
  etat             TEXT        NOT NULL CHECK (etat IN (
                     'en_cours','emise','emise_degradee','annulee','refusee','echec')),
  motif            TEXT        CHECK (motif IN (
                     'image_non_marquable','marquage_echec','controle_copie_echec','protocole_non_autorise',
                     'identifiant_residuel','attestation_absente','original_altere')),
  kid              INTEGER     CHECK (kid IS NULL OR kid BETWEEN 0 AND 65535),
  version_s        SMALLINT    CHECK (version_s IS NULL OR version_s BETWEEN 1 AND 255),
  b_eff            SMALLINT    CHECK (b_eff IS NULL OR b_eff BETWEEN 1 AND 16),
  mask_digest      BYTEA       CHECK (mask_digest IS NULL OR length(mask_digest) = 32),
  sop_instance_uid TEXT        CHECK (sop_instance_uid IS NULL OR sop_instance_uid ~ '^[0-9]+(\.[0-9]+)*$'
                                      AND char_length(sop_instance_uid) <= 64),
  sha256_copie     BYTEA       CHECK (sha256_copie IS NULL OR length(sha256_copie) = 32),
  issued_at        TIMESTAMPTZ NOT NULL DEFAULT date_trunc('second', now()),
  degradee         BOOLEAN     NOT NULL,
  emetteur         UUID        NOT NULL,
  cree_le          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, image_id) REFERENCES image (tenant_id, id),
  FOREIGN KEY (tenant_id, destinataire_id) REFERENCES destinataire (tenant_id, id),
  CHECK (issued_at = date_trunc('second', issued_at)),
  CHECK (NOT degradee OR (kid IS NULL AND version_s IS NULL AND mask_digest IS NULL)),
  CHECK (degradee OR etat IN ('en_cours','refusee','echec','annulee')
         OR (kid IS NOT NULL AND version_s IS NOT NULL AND b_eff IS NOT NULL AND mask_digest IS NOT NULL)),
  CHECK (etat NOT IN ('emise','emise_degradee') OR (sop_instance_uid IS NOT NULL AND sha256_copie IS NOT NULL)),
  CHECK ((etat = 'emise_degradee') = degradee OR etat IN ('en_cours','refusee','echec','annulee'))
);
CREATE INDEX emission_sop ON emission (tenant_id, sop_instance_uid);
CREATE INDEX emission_image ON emission (tenant_id, image_id);

-- Une émission ne change que d'état, une seule fois (en_cours → état final), avec son motif. issued_at est posé par
-- la base à l'insertion (à la seconde, comme la charge W) : une valeur à plus d'une minute de l'horloge est refusée.
CREATE FUNCTION emission_garde() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.etat <> 'en_cours' THEN
      RAISE EXCEPTION 'emission : une émission naît en_cours' USING ERRCODE = '23514';
    END IF;
    IF NEW.issued_at < now() - interval '1 minute' OR NEW.issued_at > now() + interval '1 minute' THEN
      RAISE EXCEPTION 'emission : issued_at hors de l''horloge du serveur' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.etat <> 'en_cours' THEN
    RAISE EXCEPTION 'emission : état final, plus aucune modification' USING ERRCODE = '42501';
  END IF;
  IF (NEW.id, NEW.tenant_id, NEW.image_id, NEW.destinataire_id, NEW.flux, NEW.kid, NEW.version_s, NEW.b_eff,
      NEW.mask_digest, NEW.sop_instance_uid, NEW.sha256_copie, NEW.issued_at, NEW.degradee, NEW.emetteur, NEW.cree_le)
     IS DISTINCT FROM
     (OLD.id, OLD.tenant_id, OLD.image_id, OLD.destinataire_id, OLD.flux, OLD.kid, OLD.version_s, OLD.b_eff,
      OLD.mask_digest, OLD.sop_instance_uid, OLD.sha256_copie, OLD.issued_at, OLD.degradee, OLD.emetteur, OLD.cree_le)
  THEN
    RAISE EXCEPTION 'emission : seul l''état change' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$;

-- Copies reçues (côté destinataire). Écrites seulement par livrer_copie(), ajout seul.
CREATE TABLE copie_recue (
  id                     UUID        PRIMARY KEY,   -- identifiant de l'émission
  tenant_id              UUID        NOT NULL REFERENCES tenant (id),
  emetteur_tenant        UUID        NOT NULL REFERENCES tenant (id),
  etablissement_emetteur TEXT        NOT NULL CHECK (etablissement_emetteur ~ '^[A-Za-z0-9][A-Za-z0-9 ._''-]{0,127}$'),
  destinataire_compte    UUID        NOT NULL,
  flux                   TEXT        NOT NULL CHECK (flux IN ('clinique','recherche')),
  modalite               TEXT        NOT NULL CHECK (modalite IN ('CR','DX','CT','MR')),
  kid                    INTEGER     CHECK (kid IS NULL OR kid BETWEEN 0 AND 65535),
  issuer_id              INTEGER     NOT NULL,
  version_s              SMALLINT    CHECK (version_s IS NULL OR version_s BETWEEN 1 AND 255),
  b_eff                  SMALLINT    CHECK (b_eff IS NULL OR b_eff BETWEEN 1 AND 16),
  issued_at              TIMESTAMPTZ NOT NULL,
  sop_instance_uid       TEXT        NOT NULL CHECK (sop_instance_uid ~ '^[0-9]+(\.[0-9]+)*$'
                                                   AND char_length(sop_instance_uid) <= 64),
  sha256                 BYTEA       NOT NULL CHECK (length(sha256) = 32),
  degradee               BOOLEAN     NOT NULL,
  kid_stockage           INTEGER     NOT NULL CHECK (kid_stockage BETWEEN 0 AND 65535),
  recue_le               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (degradee OR (kid IS NOT NULL AND version_s IS NOT NULL AND b_eff IS NOT NULL))
);
CREATE INDEX copie_recue_sop ON copie_recue (tenant_id, sop_instance_uid);
CREATE INDEX copie_recue_compte ON copie_recue (tenant_id, destinataire_compte, recue_le DESC);

-- Registre des clés publiques (SEC-K05) : clés propres (enregistrées par l'outil serveur) et clés des autres
-- établissements (enregistrées par le responsable sécurité). Clé Ed25519 brute de 32 octets ; jamais de clé privée.
CREATE TABLE cle_publique (
  id               UUID        PRIMARY KEY,
  tenant_id        UUID        NOT NULL REFERENCES tenant (id),
  kid_libelle      TEXT        NOT NULL CHECK (kid_libelle ~ '^[A-Za-z0-9._:-]{1,64}$'),
  kid              INTEGER     NOT NULL CHECK (kid BETWEEN 0 AND 65535),
  issuer_id        INTEGER     NOT NULL,
  etablissement    TEXT        NOT NULL CHECK (etablissement ~ '^[A-Za-z0-9][A-Za-z0-9 ._''-]{0,127}$'),
  usage            TEXT        NOT NULL CHECK (usage IN ('signature_w','ancrage_journal')),
  cle              BYTEA       NOT NULL CHECK (length(cle) = 32),
  valide_du        TIMESTAMPTZ NOT NULL,
  valide_au        TIMESTAMPTZ,
  statut           TEXT        NOT NULL CHECK (statut IN ('active','expiree','revoquee','remplacee')),
  revoquee_le      TIMESTAMPTZ,
  motif_revocation TEXT        CHECK (motif_revocation IS NULL OR (char_length(motif_revocation) BETWEEN 3 AND 500
                                      AND motif_revocation !~ '[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]')),
  propre           BOOLEAN     NOT NULL,
  cree_le          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, kid_libelle),
  UNIQUE (tenant_id, issuer_id, kid, usage),
  CHECK (valide_au IS NULL OR valide_au > valide_du),
  CHECK ((statut = 'revoquee') = (revoquee_le IS NOT NULL)),
  CHECK (statut = 'revoquee' OR motif_revocation IS NULL)
);

-- Une clé ne change que de statut et de dates de fin, dans un seul sens : active → expiree | remplacee | revoquee,
-- expiree | remplacee → revoquee. Révoquée : définitif. La clé elle-même ne change jamais.
CREATE FUNCTION cle_publique_garde() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF (NEW.id, NEW.tenant_id, NEW.kid_libelle, NEW.kid, NEW.issuer_id, NEW.etablissement, NEW.usage, NEW.cle,
      NEW.valide_du, NEW.propre, NEW.cree_le)
     IS DISTINCT FROM
     (OLD.id, OLD.tenant_id, OLD.kid_libelle, OLD.kid, OLD.issuer_id, OLD.etablissement, OLD.usage, OLD.cle,
      OLD.valide_du, OLD.propre, OLD.cree_le) THEN
    RAISE EXCEPTION 'cle_publique : seuls le statut et les dates de fin changent' USING ERRCODE = '42501';
  END IF;
  IF OLD.statut = 'revoquee'
     OR (OLD.statut IN ('expiree','remplacee') AND NEW.statut NOT IN (OLD.statut, 'revoquee'))
     OR (NEW.statut = 'active' AND OLD.statut <> 'active') THEN
    RAISE EXCEPTION 'cle_publique : transition de statut refusée' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$;

-- Vérifications et analyses (traitements asynchrones).
CREATE TABLE traitement (
  id             UUID             PRIMARY KEY,
  tenant_id      UUID             NOT NULL REFERENCES tenant (id),
  type           TEXT             NOT NULL CHECK (type IN ('verification','analyse')),
  etat           TEXT             NOT NULL CHECK (etat IN ('en_cours','termine','echec')),
  verdict        TEXT             CHECK (verdict IN ('conforme','non_conforme')),
  motif          TEXT             CHECK (motif IN (
                                    'preuve_valide','preuve_absente','format_invalide','version_inconnue',
                                    'cle_inconnue','cle_expiree','cle_revoquee','signature_invalide','masque_modifie',
                                    'roi_modifiee','partition_s_modifiee','profil_non_pris_en_charge')),
  resultat       TEXT             CHECK (resultat IN ('attribue','incertain','impossible')),
  seuil          DOUBLE PRECISION CHECK (seuil IS NULL OR seuil BETWEEN -1e6 AND 1e6),
  accuses        JSONB            CHECK (accuses IS NULL OR jsonb_typeof(accuses) = 'array'),
  emission_id    UUID,
  sha256_fichier BYTEA            NOT NULL CHECK (length(sha256_fichier) = 32),
  demandeur      UUID             NOT NULL,
  cree_le        TIMESTAMPTZ      NOT NULL DEFAULT now(),
  termine_le     TIMESTAMPTZ,
  CHECK ((etat = 'en_cours') = (termine_le IS NULL)),
  CHECK (type = 'verification' OR (verdict IS NULL AND motif IS NULL)),
  CHECK (type = 'analyse' OR (resultat IS NULL AND seuil IS NULL AND accuses IS NULL)),
  CHECK (etat <> 'termine' OR type <> 'verification' OR (verdict IS NOT NULL AND motif IS NOT NULL)),
  CHECK (etat <> 'termine' OR type <> 'analyse' OR resultat IS NOT NULL)
);
CREATE INDEX traitement_en_cours ON traitement (etat) WHERE etat = 'en_cours';

-- Un traitement termine une seule fois ; ses données d'entrée ne changent pas.
CREATE FUNCTION traitement_garde() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
  IF OLD.etat <> 'en_cours' THEN
    RAISE EXCEPTION 'traitement : déjà terminé' USING ERRCODE = '42501';
  END IF;
  IF (NEW.id, NEW.tenant_id, NEW.type, NEW.sha256_fichier, NEW.demandeur, NEW.cree_le)
     IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.type, OLD.sha256_fichier, OLD.demandeur, OLD.cree_le) THEN
    RAISE EXCEPTION 'traitement : données d''entrée immuables' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$$;

-- Alertes A1 à A7 (AlertRule). Variantes internes, présentées par le contrat sous leur règle : A1B (A1),
-- ANCHOR_FAILURE et VERIFICATION_STALE (A7 : journal ou ancrages). Ajout seul.
CREATE TABLE alerte (
  id          UUID        PRIMARY KEY,
  tenant_id   UUID        NOT NULL REFERENCES tenant (id),
  regle       TEXT        NOT NULL CHECK (regle IN ('A1','A1B','A2','A3','A4','A5','A6','A7',
                                                       'ANCHOR_FAILURE','VERIFICATION_STALE')),
  gravite     TEXT        NOT NULL CHECK (gravite IN ('haute','moyenne','basse')),
  acteur      TEXT        CHECK (acteur IS NULL OR acteur ~ '^[A-Za-z0-9._:-]{1,64}$'),
  correlation TEXT        CHECK (correlation IS NULL OR correlation ~ '^[A-Za-z0-9-]{1,64}$'),
  audit_seq   BIGINT      CHECK (audit_seq IS NULL OR audit_seq >= 1),
  horodatage  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX alerte_date ON alerte (tenant_id, horodatage DESC);
CREATE UNIQUE INDEX alerte_une_par_evenement ON alerte (tenant_id, regle, audit_seq) WHERE audit_seq IS NOT NULL;

-- Paramètres du tenant : liste fermée de clés, valeurs entières bornées.
CREATE TABLE parametre (
  tenant_id   UUID        NOT NULL REFERENCES tenant (id),
  cle         TEXT        NOT NULL CHECK (cle IN (
                'emission.degradee.seuil_a4','journal.conservation_jours','import.taille_max_octets')),
  valeur      TEXT        NOT NULL,
  modifie_par UUID        NOT NULL,
  modifie_le  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, cle),
  CHECK (CASE
           WHEN valeur !~ '^[0-9]{1,9}$'                THEN false
           WHEN cle = 'emission.degradee.seuil_a4'      THEN valeur::integer BETWEEN 1 AND 50
           WHEN cle = 'journal.conservation_jours'      THEN valeur::integer BETWEEN 365 AND 3650
           WHEN cle = 'import.taille_max_octets'        THEN valeur::integer BETWEEN 1048576 AND 83886080
           ELSE false
         END)
);

-- Ajout seul et gardes.
CREATE TRIGGER decision_roni_ajout_seul BEFORE UPDATE OR DELETE ON decision_roni
  FOR EACH ROW EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER decision_roni_pas_de_vidage BEFORE TRUNCATE ON decision_roni
  FOR EACH STATEMENT EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER copie_recue_ajout_seul BEFORE UPDATE OR DELETE ON copie_recue
  FOR EACH ROW EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER copie_recue_pas_de_vidage BEFORE TRUNCATE ON copie_recue
  FOR EACH STATEMENT EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER alerte_ajout_seul BEFORE UPDATE OR DELETE ON alerte
  FOR EACH ROW EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER alerte_pas_de_vidage BEFORE TRUNCATE ON alerte
  FOR EACH STATEMENT EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER emission_garde BEFORE INSERT OR UPDATE ON emission
  FOR EACH ROW EXECUTE FUNCTION emission_garde();
CREATE TRIGGER emission_pas_de_suppression BEFORE DELETE ON emission
  FOR EACH ROW EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER emission_pas_de_vidage BEFORE TRUNCATE ON emission
  FOR EACH STATEMENT EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER cle_publique_garde BEFORE UPDATE ON cle_publique
  FOR EACH ROW EXECUTE FUNCTION cle_publique_garde();
CREATE TRIGGER cle_publique_pas_de_suppression BEFORE DELETE ON cle_publique
  FOR EACH ROW EXECUTE FUNCTION api_refuse_modification();
CREATE TRIGGER traitement_garde BEFORE UPDATE ON traitement
  FOR EACH ROW EXECUTE FUNCTION traitement_garde();
CREATE TRIGGER traitement_pas_de_suppression BEFORE DELETE ON traitement
  FOR EACH ROW EXECUTE FUNCTION api_refuse_modification();

-- Sécurité au niveau des lignes : ENABLE + FORCE, tenant de session.
DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['etablissement','image','decision_roni','destinataire','emission','copie_recue',
                           'cle_publique','traitement','alerte','parametre'] LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON public.%I USING (tenant_id = public.medimage_current_tenant()) '
                   'WITH CHECK (tenant_id = public.medimage_current_tenant())', t || '_tenant', t);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------------------
-- 4. Livraison d'une copie (§ 4) : la seule écriture dans un autre tenant que celui de la session.
--    Appelée dans la transaction de l'émetteur (tenant de session = émetteur). Le tenant
--    destinataire n'est jamais un argument : il est lu dans la table destinataire de
--    l'émetteur, d'après l'émission. Contrôles : émission en_cours de l'émetteur,
--    destinataire actif, tenant destinataire actif, compte destinataire existant dans son
--    tenant, non verrouillé, avec un rôle compatible avec le flux (clinique : specialiste ;
--    recherche : chercheur). Écrit copie_recue dans le tenant destinataire, puis rétablit
--    le tenant de session. Une seule transaction : si l'émetteur annule, la copie reçue
--    disparaît aussi. Rend le tenant destinataire, ou lève 42501 sans détail.
-- ---------------------------------------------------------------------------
CREATE FUNCTION livrer_copie(p_emission UUID, p_kid_stockage INTEGER) RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_emetteur UUID := public.medimage_current_tenant();
  e         public.emission%ROWTYPE;
  d         public.destinataire%ROWTYPE;
  etab      public.etablissement%ROWTYPE;
  img       public.image%ROWTYPE;
  v_roles   TEXT[];
  v_verrou  TIMESTAMPTZ;
  role_flux TEXT;
BEGIN
  IF v_emetteur IS NULL THEN
    RAISE EXCEPTION 'livrer_copie : tenant de session requis' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO e FROM public.emission WHERE id = p_emission AND tenant_id = v_emetteur;
  IF NOT FOUND OR e.etat <> 'en_cours' OR e.sop_instance_uid IS NULL OR e.sha256_copie IS NULL THEN
    RAISE EXCEPTION 'livrer_copie : émission inconnue ou déjà terminée' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO d FROM public.destinataire WHERE id = e.destinataire_id AND tenant_id = v_emetteur;
  SELECT * INTO etab FROM public.etablissement WHERE tenant_id = v_emetteur;
  SELECT * INTO img FROM public.image WHERE id = e.image_id AND tenant_id = v_emetteur;
  IF d.id IS NULL OR NOT d.actif OR d.flux <> e.flux OR etab.tenant_id IS NULL OR img.id IS NULL THEN
    RAISE EXCEPTION 'livrer_copie : destinataire refusé' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM public.tenant t WHERE t.id = d.destinataire_tenant AND t.status = 'active') THEN
    RAISE EXCEPTION 'livrer_copie : destinataire refusé' USING ERRCODE = '42501';
  END IF;

  role_flux := CASE e.flux WHEN 'clinique' THEN 'specialiste' ELSE 'chercheur' END;
  PERFORM pg_catalog.set_config('medimage.tenant_id', d.destinataire_tenant::text, true);
  SELECT a.roles, a.locked_until INTO v_roles, v_verrou FROM public.account a
   WHERE a.id = d.destinataire_compte AND a.tenant_id = d.destinataire_tenant;
  IF v_roles IS NULL OR NOT (role_flux = ANY (v_roles)) OR (v_verrou IS NOT NULL AND v_verrou > now()) THEN
    PERFORM pg_catalog.set_config('medimage.tenant_id', v_emetteur::text, true);
    RAISE EXCEPTION 'livrer_copie : destinataire refusé' USING ERRCODE = '42501';
  END IF;
  INSERT INTO public.copie_recue (id, tenant_id, emetteur_tenant, etablissement_emetteur, destinataire_compte, flux,
                                  modalite, kid, issuer_id, version_s, b_eff, issued_at, sop_instance_uid, sha256,
                                  degradee, kid_stockage)
  VALUES (e.id, d.destinataire_tenant, v_emetteur, etab.libelle, d.destinataire_compte, e.flux, img.modalite, e.kid,
          etab.issuer_id, e.version_s, e.b_eff, e.issued_at, e.sop_instance_uid, e.sha256_copie, e.degradee,
          p_kid_stockage);
  PERFORM pg_catalog.set_config('medimage.tenant_id', v_emetteur::text, true);
  RETURN d.destinataire_tenant;
END
$$;

-- Tenant destinataire d'une émission en cours, sans rien écrire : le fichier est chiffré avec sa KEK avant
-- livrer_copie(). Droits de l'appelant (sécurité au niveau des lignes) ; NULL si refusé.
CREATE FUNCTION tenant_destinataire(p_emission UUID) RETURNS UUID
LANGUAGE sql STABLE
SET search_path = pg_catalog, public
AS $$
  SELECT d.destinataire_tenant
    FROM public.emission e JOIN public.destinataire d ON d.id = e.destinataire_id AND d.tenant_id = e.tenant_id
   WHERE e.id = p_emission AND e.etat = 'en_cours' AND d.actif
$$;

-- ---------------------------------------------------------------------------
-- 5. Droits et propriétaires.
-- ---------------------------------------------------------------------------
REVOKE ALL ON etablissement, image, decision_roni, destinataire, emission, copie_recue, cle_publique, traitement,
              alerte, parametre FROM PUBLIC;

-- WAR api : lecture de tous les registres du tenant ; écriture de colonnes précises ; aucun DELETE ;
-- copie_recue seulement par livrer_copie().
GRANT SELECT ON etablissement, image, decision_roni, destinataire, emission, copie_recue, cle_publique, traitement,
                alerte, parametre TO api_app;
GRANT INSERT ON image, decision_roni, destinataire, traitement, cle_publique, parametre TO api_app;
GRANT INSERT (id, tenant_id, image_id, destinataire_id, flux, etat, motif, kid, version_s, b_eff, mask_digest,
              sop_instance_uid, sha256_copie, degradee, emetteur) ON emission TO api_app;   -- issued_at : la base
GRANT UPDATE (etat, motif_non_marquable) ON image TO api_app;
GRANT UPDATE (etat, motif) ON emission TO api_app;
GRANT UPDATE (libelle, etablissement_libelle, actif) ON destinataire TO api_app;
GRANT UPDATE (etat, verdict, motif, resultat, seuil, accuses, emission_id, termine_le) ON traitement TO api_app;
GRANT UPDATE (statut, valide_au, revoquee_le, motif_revocation) ON cle_publique TO api_app;
GRANT UPDATE (valeur, modifie_par, modifie_le) ON parametre TO api_app;

-- Service d'audit : alertes (écriture) et paramètres (seuils).
GRANT SELECT, INSERT ON alerte TO audit_maint_role;
GRANT SELECT ON parametre TO audit_maint_role;

-- Outils serveur (compte d'administration) : établissement du tenant et clés publiques propres.
GRANT SELECT, INSERT ON etablissement TO iam_admin;
GRANT SELECT, INSERT ON cle_publique TO iam_admin;
GRANT UPDATE (statut, valide_au) ON cle_publique TO iam_admin;

-- Fonctions : livraison et lecture du destinataire pour api ; genèse pour les écrivains et lecteurs de la chaîne.
REVOKE ALL ON FUNCTION livrer_copie(UUID, INTEGER) FROM PUBLIC;
REVOKE ALL ON FUNCTION tenant_destinataire(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_chain_genesis(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION api_refuse_modification() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION livrer_copie(UUID, INTEGER) TO api_app;
GRANT EXECUTE ON FUNCTION tenant_destinataire(UUID) TO api_app;
GRANT EXECUTE ON FUNCTION audit_chain_genesis(UUID) TO app_role, audit_maint_role;

-- livrer_copie lit le compte destinataire (rôles, verrou) et le statut du tenant.
GRANT SELECT (id, tenant_id, roles, locked_until) ON account TO api_owner;
GRANT SELECT (id, status) ON tenant TO api_owner;
GRANT REFERENCES ON tenant TO api_owner;

ALTER TABLE etablissement OWNER TO api_owner;
ALTER TABLE image         OWNER TO api_owner;
ALTER TABLE decision_roni OWNER TO api_owner;
ALTER TABLE destinataire  OWNER TO api_owner;
ALTER TABLE emission      OWNER TO api_owner;
ALTER TABLE copie_recue   OWNER TO api_owner;
ALTER TABLE cle_publique  OWNER TO api_owner;
ALTER TABLE traitement    OWNER TO api_owner;
ALTER TABLE alerte        OWNER TO api_owner;
ALTER TABLE parametre     OWNER TO api_owner;
ALTER FUNCTION api_refuse_modification()     OWNER TO api_owner;
ALTER FUNCTION emission_garde()              OWNER TO api_owner;
ALTER FUNCTION cle_publique_garde()          OWNER TO api_owner;
ALTER FUNCTION traitement_garde()            OWNER TO api_owner;
ALTER FUNCTION livrer_copie(UUID, INTEGER)   OWNER TO api_owner;
ALTER FUNCTION tenant_destinataire(UUID)     OWNER TO api_owner;
ALTER FUNCTION audit_chain_genesis(UUID)     OWNER TO platform_owner;
