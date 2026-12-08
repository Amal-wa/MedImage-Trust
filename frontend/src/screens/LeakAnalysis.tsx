import { useState } from 'react'
import { apiPath, poll } from '../api/client'
import type { Analyse } from '../api/types'
import { uploadDicom, type UploadResult } from '../api/upload'
import { withRecentAuth } from '../auth/reauth'
import { Digests } from '../ui/Digests'
import { ErrorNotice } from '../ui/ErrorNotice'
import { FilePicker } from '../ui/FilePicker'
import { Notice } from '../ui/Notice'

const CONFIANCE = { elevee: 'élevée', moyenne: 'moyenne', faible: 'faible' } as const

/**
 * CU08, P4 : analyse d'une copie suspecte. Liste d'accusés avec score et confiance, éventuellement vide ; aucun nom
 * n'est affiché si le serveur ne conclut pas à une attribution (seuil non franchi, RM09, SEC-D04). Un résultat n'est
 * jamais présenté comme une preuve.
 */
export function LeakAnalysis() {
  const [file, setFile] = useState<File | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [upload, setUpload] = useState<UploadResult<Analyse> | null>(null)
  const [result, setResult] = useState<Analyse | null>(null)

  async function onAnalyse() {
    if (!file) return
    setBusy(true)
    setError(null)
    setUpload(null)
    setResult(null)
    try {
      const up = await withRecentAuth(() => uploadDicom<Analyse>('/analyses', file))
      setUpload(up)
      setResult(await poll<Analyse>(apiPath`/analyses/${up.body.id}`, (a) => a.etat === 'en_cours'))
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  const accuses = result?.resultat === 'attribue' ? (result.accuses ?? []) : []
  return (
    <section aria-labelledby="analyse">
      <h1 id="analyse">Analyse d’une copie suspecte</h1>
      <Notice kind="avertissement" title="Résultat indicatif, pas une preuve">
        Une analyse d’attribution donne des scores statistiques. Elle ne constitue pas une preuve et ne suffit pas à
        mettre en cause un destinataire. L’analyse est journalisée.
      </Notice>
      <FilePicker label="Copie suspecte (DICOM)" onFile={setFile} disabled={busy} />
      <button type="button" onClick={onAnalyse} disabled={!file || busy}>
        Analyser
      </button>
      {busy && <Notice kind="operation">Analyse en cours…</Notice>}
      {error !== null && <ErrorNotice error={error} />}
      {upload && <Digests client={upload.clientSha256} server={upload.serverSha256} confirmed={upload.confirmed} />}
      {result?.etat === 'echec' && <Notice kind="erreur">L’analyse n’a pas pu aboutir.</Notice>}
      {result?.etat === 'termine' && (
        <div data-testid="rapport">
          {result.resultat === 'attribue' && accuses.length > 0 ? (
            <Notice kind="resultat" title="Rapport d’attribution (indicatif)">
              <table>
                <caption>
                  Destinataires dont le score dépasse le seuil
                  {result.seuil !== undefined ? ` (seuil : ${result.seuil})` : ''}
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Destinataire</th>
                    <th scope="col">Score</th>
                    <th scope="col">Confiance</th>
                  </tr>
                </thead>
                <tbody>
                  {accuses.map((a) => (
                    <tr key={a.destinataireId}>
                      <td>{a.libelle}</td>
                      <td>{a.score}</td>
                      <td>{CONFIANCE[a.confiance] ?? a.confiance}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p>Ce rapport n’est pas une preuve.</p>
            </Notice>
          ) : (
            <Notice kind="resultat" title="Attribution impossible ou incertaine" testId="attribution-incertaine">
              Aucun destinataire ne franchit le seuil d’accusation : personne n’est désigné.
            </Notice>
          )}
        </div>
      )}
    </section>
  )
}
