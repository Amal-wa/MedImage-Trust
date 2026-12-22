import { useState } from 'react'
import { Link } from 'react-router'
import type { Image } from '../api/types'
import { uploadDicom, type UploadResult } from '../api/upload'
import { Digests } from '../ui/Digests'
import { ErrorNotice } from '../ui/ErrorNotice'
import { FilePicker } from '../ui/FilePicker'
import { ETAT_IMAGE, MOTIF_NON_MARQUABLE, imageCourte } from '../ui/libelles'
import { Notice } from '../ui/Notice'

/** CU02 : import avec SHA-256 (SEC-F03) et limite de taille (SEC-F02) ; délai de 120 s. */
export function Import() {
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [result, setResult] = useState<UploadResult<Image> | null>(null)

  async function onImport() {
    if (!file) return
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      setResult(await uploadDicom<Image>('/images', file))
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  const image = result?.body
  return (
    <section aria-labelledby="import">
      <h1 id="import">Importer une image DICOM</h1>
      <FilePicker label="Fichier DICOM à importer" onFile={(f) => { setFile(f); setResult(null); setError(null) }} disabled={busy} />
      <button type="button" onClick={onImport} disabled={!file || busy}>
        Importer
      </button>
      {busy && <Notice kind="operation">Calcul du SHA-256 et envoi du fichier (120 s au plus)…</Notice>}
      {error !== null && <ErrorNotice error={error} title="Import refusé" />}
      {result && <Digests client={result.clientSha256} server={result.serverSha256} confirmed={result.confirmed} />}
      {image && result?.confirmed && (
        <Notice kind="resultat" title="Original archivé">
          <p>
            Image <span data-testid="image-id">{imageCourte(image)}</span>
            {image.referenceDossier && (
              <>
                {' '}
                · référence de dossier à reporter dans le dossier du patient :{' '}
                <code data-testid="reference-dossier">{image.referenceDossier}</code>
              </>
            )}
          </p>
          <p>
            État : <span data-testid="etat-image">{ETAT_IMAGE[image.etat]}</span>
            {image.motifNonMarquable && ` — ${MOTIF_NON_MARQUABLE[image.motifNonMarquable]}`}
          </p>
          {(image.etat === 'roni_proposee' || image.etat === 'analyse_en_cours') && (
            <p>
              <Link to={`/images/${encodeURIComponent(image.id)}/roni`}>Examiner et valider la RONI proposée</Link>
            </p>
          )}
        </Notice>
      )}
    </section>
  )
}
