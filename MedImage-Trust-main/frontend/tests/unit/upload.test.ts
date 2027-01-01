import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import type { Image } from '../../src/api/types'
import {
  checkFileSize,
  FileTooLargeError,
  MAX_FILE_BYTES,
  sha256,
  uploadDicom,
  UPLOAD_TIMEOUT_MS,
} from '../../src/api/upload'
import { cfg, dicomFile, loginAs, recordRequests, server } from './helpers'

/** Faux fichier dont le contenu ne peut pas être lu : toute lecture fait échouer le test. */
function unreadable(size: number): File {
  const fail = () => {
    throw new Error('le fichier a été lu')
  }
  return { size, name: 'gros.dcm', type: 'application/dicom', arrayBuffer: fail, slice: fail, stream: fail, text: fail } as unknown as File
}

describe('T-SEC-F02 T-SEC08 limite de 80 Mio contrôlée avant toute lecture', () => {
  it('83 886 081 octets : refusé sans lecture ni envoi', async () => {
    await loginAs('clinicien')
    const seen = recordRequests()
    const f = unreadable(MAX_FILE_BYTES + 1)
    expect(() => checkFileSize(f)).toThrow(FileTooLargeError)
    await expect(uploadDicom('/images', f)).rejects.toBeInstanceOf(FileTooLargeError)
    expect(seen).toHaveLength(0)
  })
  it('83 886 080 octets (la limite) : accepté par le contrôle', () => {
    expect(MAX_FILE_BYTES).toBe(83_886_080)
    expect(() => checkFileSize(unreadable(MAX_FILE_BYTES))).not.toThrow()
  })
  it('fichier vide : refusé', () => {
    expect(() => checkFileSize(unreadable(0))).toThrow()
  })
})

describe('T-SEC-F03 SHA-256 client dans l’en-tête et confirmation par le serveur', () => {
  it('calcule le SHA-256 par crypto.subtle (vecteur « abc »)', async () => {
    const d = await sha256(new File([new TextEncoder().encode('abc')], 'a'))
    expect(d.hex).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    expect(d.base64).toBe('ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=')
  })

  it('envoie Repr-Digest, application/dicom, délai 120 s ; confirme le SHA-256 renvoyé', async () => {
    await loginAs('clinicien')
    const seen = recordRequests()
    const timeout = vi.spyOn(AbortSignal, 'timeout')
    const file = dicomFile()
    const r = await uploadDicom<Image>('/images', file)
    const d = await sha256(file)
    const req = seen.find((s) => s.method === 'POST' && s.url.endsWith('/api/images'))
    expect(req?.headers.get('Repr-Digest')).toBe(`sha-256=:${d.base64}:`)
    expect(req?.headers.get('Content-Type')).toBe('application/dicom')
    expect(timeout).toHaveBeenCalledWith(UPLOAD_TIMEOUT_MS)
    expect(UPLOAD_TIMEOUT_MS).toBe(120_000)
    expect(r.clientSha256).toBe(d.hex)
    expect(r.serverSha256).toBe(d.hex)
    expect(r.confirmed).toBe(true)
  })

  it('SHA-256 différent renvoyé par le serveur : non confirmé', async () => {
    await loginAs('clinicien')
    const r = await uploadDicom<Image>('/images', dicomFile('SYNTHETIQUE altere'))
    expect(r.confirmed).toBe(false)
    expect(r.serverSha256).not.toBe(r.clientSha256)
  })

  it('le serveur rejette un fichier dont le condensat ne correspond pas (422)', async () => {
    await loginAs('clinicien')
    server.use(
      http.post(`${cfg.apiOrigin}/api/images`, () =>
        HttpResponse.json({ type: 'about:blank', title: 'x', status: 422 }, { status: 422, headers: { 'Content-Type': 'application/problem+json' } }),
      ),
    )
    await expect(uploadDicom('/images', dicomFile())).rejects.toMatchObject({ kind: 'rejected' })
  })
})
