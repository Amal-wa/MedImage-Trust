import { Notice } from './Notice'

/** Confirmation SHA-256 (SEC-F03) : valeur calculée par la PWA et valeur renvoyée par le serveur. */
export function Digests(props: { client: string; server: string | undefined; confirmed: boolean }) {
  return (
    <Notice
      kind={props.confirmed ? 'resultat' : 'erreur'}
      title={props.confirmed ? 'Empreinte SHA-256 confirmée' : 'Empreintes SHA-256 différentes'}
      testId="digests"
    >
      <dl className="digests">
        <dt>SHA-256 calculé dans le navigateur</dt>
        <dd>
          <code data-testid="sha-client">{props.client}</code>
        </dd>
        <dt>SHA-256 renvoyé par le serveur</dt>
        <dd>
          <code data-testid="sha-serveur">{props.server ?? '(absent)'}</code>
        </dd>
      </dl>
      {!props.confirmed && <p>Le fichier reçu par le serveur ne correspond pas : ne l&apos;utilisez pas.</p>}
    </Notice>
  )
}
