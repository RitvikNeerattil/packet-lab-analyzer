import { recent, type Recent } from './schema'
export function historyList(): Recent[] {
  try {
    const raw = localStorage.getItem('analyses') || '[]'
    if (raw.length > 500000) return []
    const rows: unknown = JSON.parse(raw)
    if (Array.isArray(rows))
      return rows.slice(0, 200).flatMap((row) => {
        try {
          return [recent(row)]
        } catch {
          return []
        }
      })
  } catch {
    /* Storage blocked */
  }
  return []
}
export function update(id: string, item?: Recent) {
  try {
    const rows = historyList().filter((r) => r.id !== id)
    if (item) rows.unshift(item)
    localStorage.setItem('analyses', JSON.stringify(rows.slice(0, 200)))
    return true
  } catch {
    return false
  }
}
export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message)
  }
}
let key = ''
try {
  key = sessionStorage.getItem('access') || ''
} catch {
  /* Memory only */
}
let pending: Promise<string> | undefined
export function ask(refused: boolean) {
  if (!pending)
    pending = new Promise<string>((resolve, reject) => {
      const dialog = document.querySelector<HTMLDialogElement>('#access')!
      const input = dialog.querySelector('input')!
      dialog.returnValue = ''
      dialog.querySelector('[role=alert]')!.textContent = refused
        ? 'That access key was not accepted.'
        : ''
      dialog.onclose = () => {
        pending = undefined
        const value = input.value.trim()
        input.value = ''
        if (dialog.returnValue !== 'ok' || !value) {
          reject(Error('Access key required.'))
          return
        }
        key = value
        try {
          sessionStorage.setItem('access', key)
        } catch {
          /* Memory only */
        }
        resolve(key)
      }
      dialog.showModal()
      input.focus()
    })
  return pending
}
type Options = {
  method?: 'POST' | 'DELETE'
  file?: File
  token?: string
  signal?: AbortSignal
  progress?: (n: number) => void
}
function send(path: string, options: Options) {
  return new Promise<unknown>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    const { file, token, signal, progress } = options
    signal?.throwIfAborted()
    xhr.open(options.method || 'GET', '/api/v1' + path)
    xhr.responseType = 'json'
    if (key) xhr.setRequestHeader('X-Access-Key', key)
    if (token) xhr.setRequestHeader('X-Delete-Token', token)
    const abort = () => xhr.abort()
    signal?.addEventListener('abort', abort)
    xhr.onloadend = () => signal?.removeEventListener('abort', abort)
    xhr.onabort = () => reject(new DOMException('Cancelled', 'AbortError'))
    xhr.onerror = () => reject(new ApiError(0, 'Connection lost.'))
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(xhr.response)
        return
      }
      const message = xhr.response?.error?.message
      const delay = xhr.getResponseHeader('Retry-After')
      reject(
        new ApiError(
          xhr.status,
          xhr.status === 429
            ? 'Too many requests. Retry after ' + (delay || 'a few') + ' seconds.'
            : typeof message === 'string'
              ? message.slice(0, 1024)
              : 'Request failed. Please try again.',
        ),
      )
    }
    if (file) {
      const body = new FormData()
      body.append('file', file)
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) progress?.(Math.round((e.loaded / e.total) * 100))
      }
      xhr.send(body)
    } else xhr.send()
  })
}
export async function api<T>(
  path: string,
  read: (v: unknown) => T,
  options: Options = {},
): Promise<T> {
  for (;;) {
    const used = key
    try {
      return read(await send(path, options))
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) throw e
      options.signal?.throwIfAborted()
      if (used === key) await ask(used !== '')
    }
  }
}
export const message = (e: unknown) => (e instanceof Error ? e.message : 'Request failed.')
