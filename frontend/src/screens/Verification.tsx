import { useState } from 'react'
import { apiPath, poll } from '../api/client'
import type { Verification as VerificationT } from '../api/types'
import { uploadDicom, type UploadResult } from '../api/upload'
import { Digests } from '../ui/Digests'
import { ErrorNotice } from '../ui/ErrorNotice'
import { FilePicker } from '../ui/FilePicker'
import { MOTIF_VERIFICATION } from '../ui/libelles'
import { Notice } from '../ui/Notice'

/**
 * CU06 : vérification de la ROI et de la provenance. Le verdict et le motif viennent de la liste fermée du serveur
 * (§8.4, V7) et sont affichés tels quels (code reçu), avec un libellé quand il est connu.
 */
export function Verification() {
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [upload, setUpload] = useState<UploadResult<VerificationT> | null>(null)
  const [result, setResult] = useState<VerificationT | null>(null)

  async function onVerify() {
    if (!file) return
    setBusy(true)
    setError(null)
    setUpload(null)
    setResult(null)
    try {
      const up = await uploadDicom<VerificationT>('/verifications', file)
      setUpload(up)
      setResult(await poll<VerificationT>(apiPath`/verifications/${up.body.id}`, (v) => v.etat === 'en_cours'))
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-labelledby="verification">
      <h1 id="verification">Vérification d’une copie</h1>
      <FilePicker label="Copie DICOM à vérifier" onFile={setFile} disabled={busy} />
      <button type="button" onClick={onVerify} disabled={!file || busy}>
        Vérifier
      </button>
      {busy && <Notice kind="operation">Vérification de la preuve en cours…</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      {upload && <Digests client={upload.clientSha256} server={upload.serverSha256} confirmed={upload.confirmed} />}
      {result?.etat === 'echec' && <Notice kind="erreur">La vérification n’a pas pu aboutir.</Notice>}
      {result?.etat === 'termine' && (
        <Notice
          kind={result.verdict === 'conforme' ? 'resultat' : 'avertissement'}
          title={result.verdict === 'conforme' ? 'Verdict : conforme' : 'Verdict : non conforme'}
          testId="verdict"
        >
          <p>
            Verdict reçu : <code data-testid="verdict-code">{result.verdict ?? '(absent)'}</code>
          </p>
          <p>
            Motif reçu : <code data-testid="motif-code">{result.motif ?? '(absent)'}</code>
            {result.verdict === 'non_conforme' && !result.motif && ' — le serveur ne donne pas d’autre détail'}
            {result.motif && MOTIF_VERIFICATION[result.motif] ? ` — ${MOTIF_VERIFICATION[result.motif]}` : ''}
          </p>
        </Notice>
      )}
    </section>
  )
}
