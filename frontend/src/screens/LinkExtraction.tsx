import { useState } from 'react'
import type { LienPatient } from '../api/types'
import { uploadDicom, type UploadResult } from '../api/upload'
import { withRecentAuth } from '../auth/reauth'
import { Digests } from '../ui/Digests'
import { ErrorNotice } from '../ui/ErrorNotice'
import { FilePicker } from '../ui/FilePicker'
import { Notice } from '../ui/Notice'

/**
 * CU05 : extraction du lien patient (réidentification autorisée, P5). Action critique (SEC02). La référence opaque
 * n'existe que dans l'état de ce composant : affichée comme texte, effacée par le bouton ou en quittant l'écran.
 * Sans droit ou sans clé : 404 générique, rien n'est restitué (CUS05).
 */
export function LinkExtraction() {
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [result, setResult] = useState<UploadResult<LienPatient> | null>(null)

  async function onExtract() {
    if (!file) return
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      setResult(await withRecentAuth(() => uploadDicom<LienPatient>('/extractions-lien', file)))
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-labelledby="extraction">
      <h1 id="extraction">Extraction du lien patient</h1>
      <Notice kind="avertissement" title="Réidentification">
        L’extraction est journalisée. La référence restituée ne doit être reportée que dans le système d’information
        de l’établissement.
      </Notice>
      <FilePicker label="Copie DICOM portant un jeton" onFile={setFile} disabled={busy} />
      <button type="button" onClick={onExtract} disabled={!file || busy}>
        Extraire le lien
      </button>
      {busy && <Notice kind="operation">Vérification du droit et extraction…</Notice>}
      {error !== null && <ErrorNotice error={error} title="Aucun lien restitué" />}
      {result && <Digests client={result.clientSha256} server={result.serverSha256} confirmed={result.confirmed} />}
      {result?.confirmed && (
        <Notice kind="resultat" title="Référence de dossier">
          <p>
            <output data-testid="reference">{result.body.reference}</output>
          </p>
          <button type="button" className="secondary" onClick={() => setResult(null)}>
            Effacer
          </button>
        </Notice>
      )}
    </section>
  )
}
