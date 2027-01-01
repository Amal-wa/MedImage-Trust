import { useId, useState, type ChangeEvent } from 'react'
import { checkFileSize, MAX_FILE_BYTES } from '../api/upload'
import { ErrorNotice } from './ErrorNotice'

/**
 * Choix d'un fichier DICOM. La taille est contrôlée dès la sélection, sans lire le fichier (SEC-F02) : un fichier de
 * plus de 80 Mio est refusé et n'est jamais transmis.
 */
export function FilePicker(props: { label: string; onFile: (f: File | null) => void; disabled?: boolean }) {
  const id = useId()
  const [error, setError] = useState<unknown>(null)
  const [file, setFile] = useState<File | null>(null)

  function onChange(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0] ?? null
    setError(null)
    if (f) {
      try {
        checkFileSize(f)
      } catch (err) {
        setError(err)
        setFile(null)
        props.onFile(null)
        e.target.value = ''
        return
      }
    }
    setFile(f)
    props.onFile(f)
  }

  return (
    <div className="field">
      <label htmlFor={id}>{props.label}</label>
      <input
        id={id}
        type="file"
        accept=".dcm,application/dicom"
        onChange={onChange}
        disabled={props.disabled}
        aria-describedby={`${id}-aide`}
      />
      <p id={`${id}-aide`} className="hint">
        Fichier DICOM, {MAX_FILE_BYTES.toLocaleString('fr-FR')} octets (80 Mio) au plus.
      </p>
      {file && (
        <p className="hint" data-testid="file-size">
          Taille : {file.size.toLocaleString('fr-FR')} octets
        </p>
      )}
      {error !== null && <ErrorNotice error={error} title="Fichier refusé" />}
    </div>
  )
}
