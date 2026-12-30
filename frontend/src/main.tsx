import { Component, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import { api, ApiError, historyList, message, update } from './api'
import { config, created, demos, id, stages, status, result, type Report } from './schema'
import { Dashboard } from './Dashboard'
import { fmt, date } from './logic'
import './style.css'

class Boundary extends Component<{ children: ReactNode }> {
  state = { failed: false }
  static getDerivedStateFromError() {
    return { failed: true }
  }
  render() {
    return this.state.failed ? (
      <main>
        <h1>Unable to display analysis</h1>
        <a href="/">Return to uploads</a>
      </main>
    ) : (
      this.props.children
    )
  }
}
const darkSystem = matchMedia('(prefers-color-scheme: dark)')
function Theme() {
  const [chosen, choose] = useState(() => {
    try {
      return localStorage.getItem('theme')
    } catch {
      return null
    }
  })
  const system = useSyncExternalStore(
    (changed) => {
      darkSystem.addEventListener('change', changed)
      return () => darkSystem.removeEventListener('change', changed)
    },
    () => darkSystem.matches,
  )
  const dark = chosen ? chosen === 'dark' : system
  useEffect(() => {
    // Without a choice the stylesheet follows the system by itself.
    if (chosen) document.documentElement.dataset.theme = dark ? 'dark' : 'light'
  }, [chosen, dark])
  return (
    <button
      onClick={() => {
        const next = dark ? 'light' : 'dark'
        choose(next)
        try {
          localStorage.setItem('theme', next)
        } catch {
          /* Current page only */
        }
      }}
    >
      <svg width="17" height="17" viewBox="0 0 20 20" aria-hidden="true">
        <circle cx="10" cy="10" r="8" fill="none" stroke="currentColor" strokeWidth="2" />
        <path d="M10 2a8 8 0 0 0 0 16Z" fill="currentColor" />
      </svg>
      {dark ? 'Light' : 'Dark'} mode
    </button>
  )
}
function Delete({ target, name }: { target: string; name?: string }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const [manual, setManual] = useState(!historyList().find((r) => r.id === target))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function remove() {
    const token = manual
      ? dialog.current!.querySelector('input')!.value.trim()
      : historyList().find((r) => r.id === target)?.delete_token || ''
    setBusy(true)
    setError('')
    try {
      await api('/analyses/' + target, () => null, { method: 'DELETE', token })
      update(target)
      location.replace('/')
    } catch (e) {
      if (e instanceof ApiError && [404, 410].includes(e.status)) {
        // Already gone on the server: only the entry in this browser is left.
        update(target)
        location.replace('/')
        return
      }
      setError(message(e))
      // Only a refused token is worth typing again. Other errors keep the stored one.
      if (e instanceof ApiError && e.status === 403) setManual(true)
      setBusy(false)
    }
  }
  return (
    <>
      <button
        className="danger"
        onClick={() => {
          setError('')
          dialog.current?.showModal()
        }}
      >
        Delete analysis
      </button>
      <dialog ref={dialog} aria-label="Delete analysis">
        <h2>Delete this analysis?</h2>
        <p>
          {name && <strong>{name}: </strong>}
          The results will be permanently removed for everyone with the link.
        </p>
        {manual && (
          <label>
            Delete token
            <input
              type="password"
              maxLength={64}
              autoComplete="off"
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !busy) remove()
              }}
            />
          </label>
        )}
        {error && <p role="alert">{error}</p>}
        <div className="row">
          <button onClick={() => dialog.current?.close()}>Cancel</button>
          <button className="danger" disabled={busy} onClick={remove}>
            Delete permanently
          </button>
        </div>
      </dialog>
    </>
  )
}
function Progress({ n, label }: { n: number; label: string }) {
  return (
    <>
      <div className="row spread">
        <strong aria-live="polite">{label}</strong>
        <span>{n}%</span>
      </div>
      <progress value={n} max="100" aria-label={label} />
    </>
  )
}
const megabytes = (bytes: number) => fmt(bytes / 2 ** 20) + ' MB'
function Home() {
  const [settings, set] = useState<ReturnType<typeof config>>()
  const [examples, show] = useState<ReturnType<typeof demos>>([])
  const [error, fail] = useState('')
  const [busy, start] = useState('')
  const [percent, progress] = useState(0)
  const [drag, hover] = useState(false)
  const request = useRef<AbortController | null>(null)
  const rows = historyList()
  useEffect(() => {
    api('/config', config)
      .then(set)
      .catch((e) => fail(message(e)))
    api('/demos', demos)
      .then(show)
      .catch((e) => fail(message(e)))
  }, [])
  async function submit(name: string, file?: File, demo?: string) {
    if (busy || !settings) return
    if (file && file.size > settings.max_upload_bytes) {
      fail('File too large. Choose a capture up to ' + megabytes(settings.max_upload_bytes) + '.')
      return
    }
    const controller = new AbortController()
    request.current = controller
    fail('')
    start(name)
    progress(0)
    try {
      const job = await api(demo ? '/demos/' + encodeURIComponent(demo) : '/analyses', created, {
        method: 'POST',
        file,
        progress,
        signal: controller.signal,
      })
      if (!update(job.id, { ...job, filename: name })) {
        fail('Browser storage unavailable. Save this delete token before opening your analysis.')
        setUnsaved(job)
        return
      }
      location.assign('/analyses/' + job.id)
    } catch (e) {
      if (!controller.signal.aborted) fail(message(e))
      start('')
    }
  }
  const [unsaved, setUnsaved] = useState<ReturnType<typeof created>>()
  return (
    <>
      <h1>Analyze a capture</h1>
      <p className="muted">
        Upload a packet capture to see its protocols, top talkers and timeline, and what looks wrong
        in plain English.
      </p>
      {error && (
        <p className="notice" role="alert">
          {error} {!settings && <a href="/">Retry</a>}
        </p>
      )}
      {unsaved ? (
        <section>
          <code>{unsaved.delete_token}</code>
          <p>
            <a href={'/analyses/' + unsaved.id}>Open analysis</a>
          </p>
        </section>
      ) : busy ? (
        <section>
          <h2>{busy}</h2>
          <Progress n={percent} label="Uploading" />
          <button
            onClick={() => {
              request.current?.abort()
              start('')
            }}
          >
            Cancel
          </button>
        </section>
      ) : (
        <label
          className={'drop ' + (drag ? 'drag' : '')}
          onDragOver={(e) => {
            e.preventDefault()
            hover(true)
          }}
          onDragLeave={() => hover(false)}
          onDrop={(e) => {
            e.preventDefault()
            hover(false)
            const file = e.dataTransfer.files[0]
            if (file) submit(file.name, file)
          }}
        >
          <input
            type="file"
            aria-label="Choose capture"
            disabled={!settings}
            accept=".pcap,.pcapng"
            onChange={(e) => {
              const file = e.target.files?.[0]
              if (file) submit(file.name, file)
              e.target.value = ''
            }}
          />
          <svg
            width="36"
            height="36"
            viewBox="0 0 32 32"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            aria-hidden="true"
          >
            <path d="M16 21V4M9 11l7-7 7 7M4 19v7q0 2 2 2h20q2 0 2-2v-7" />
          </svg>
          <strong>Drop a capture here</strong>
          <span>
            PCAP or PCAPNG{' '}
            {settings
              ? '· Up to ' + megabytes(settings.max_upload_bytes)
              : '· Checking upload limit…'}
          </span>
          <span className="primary">Choose file</span>
        </label>
      )}
      {settings && (
        <p className="muted">
          We delete the raw capture right after parsing and the results after{' '}
          {settings.retention_days} days.
        </p>
      )}
      <h2>Try a demo</h2>
      <div className="demos">
        {examples.map((d) => (
          <button
            disabled={!!busy || !settings}
            key={d.name}
            onClick={() => submit(d.title, undefined, d.name)}
          >
            <strong>
              {d.title} <span aria-hidden="true">→</span>
            </strong>
            <span>{d.description}</span>
          </button>
        ))}
      </div>
      <h2>Recent analyses</h2>
      {rows.length ? (
        rows.map((r) => (
          <section className="row spread" key={r.id}>
            <div>
              <a href={'/analyses/' + r.id}>{r.filename}</a>
              <div className="muted">
                {date(r.created_at)} · Expires {date(r.expires_at)}
              </div>
            </div>
            <Delete target={r.id} name={r.filename} />
          </section>
        ))
      ) : (
        <section className="muted">No analyses saved in this browser yet.</section>
      )}
    </>
  )
}
function Workspace({ target }: { target: string }) {
  const [job, set] = useState<ReturnType<typeof status>>()
  const [data, show] = useState<Report>()
  const [error, fail] = useState('')
  const [missing, gone] = useState(0)
  const [copy, label] = useState('Copy link')
  const saved = historyList().find((r) => r.id === target)
  useEffect(() => {
    let timer = 0,
      delay = 1000
    const controller = new AbortController()
    const path = '/analyses/' + target
    async function poll() {
      try {
        const j = await api(path, status, { signal: controller.signal })
        set(j)
        fail('')
        delay = 1000
        if (j.status === 'failed') return
        if (j.status === 'done') {
          show(await api(path + '/result', result, { signal: controller.signal }))
          return
        }
      } catch (e) {
        if (controller.signal.aborted) return
        if (e instanceof ApiError && [404, 410].includes(e.status)) {
          gone(e.status)
          return
        }
        fail(message(e))
        if (!(e instanceof ApiError) || (e.status > 0 && e.status < 500)) return
        delay = Math.min(delay * 2, 30000)
      }
      timer = window.setTimeout(poll, document.hidden ? Math.max(delay, 8000) : delay)
    }
    poll()
    return () => {
      controller.abort()
      clearTimeout(timer)
    }
  }, [target])
  const meta = data || job
  if (missing)
    return (
      <>
        <h1>{missing === 410 ? 'Analysis expired' : 'Analysis not found'}</h1>
        <p>
          {missing === 410
            ? 'The retention period has ended.'
            : 'This link is invalid or the analysis was deleted.'}
        </p>
        <button
          onClick={() => {
            update(target)
            location.replace('/')
          }}
        >
          Remove from history and return
        </button>
      </>
    )
  return (
    <>
      <div className="row spread">
        <h1>{saved?.filename || 'Shared analysis'}</h1>
        <div className="row">
          <button
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(location.href)
                label('Copied')
              } catch {
                label('Copy from address bar')
              }
            }}
          >
            {copy}
          </button>
          <Delete target={target} name={saved?.filename} />
        </div>
      </div>
      {meta && (
        <p className="muted">
          Created {date(meta.created_at)} · Expires {date(meta.expires_at)}
        </p>
      )}
      {error && (
        <p role="alert" className="notice">
          {error} <a href={location.pathname}>Retry</a>
        </p>
      )}
      {data ? (
        <Dashboard data={data} />
      ) : job?.status === 'failed' ? (
        <section>
          <h2>Analysis failed</h2>
          <p>
            {job.error?.code} {job.error?.message}
          </p>
          <a href="/">Upload another capture</a>
        </section>
      ) : (
        !error && (
          <section>
            <ol className="steps">
              {stages.map((s) => (
                <li key={s} aria-current={job?.status === s ? 'step' : undefined}>
                  {s}
                </li>
              ))}
            </ol>
            <Progress label={job?.stage || 'Loading analysis'} n={job?.percent || 0} />
          </section>
        )
      )}
    </>
  )
}
function Page() {
  if (location.pathname === '/') return <Home />
  try {
    return <Workspace target={id(location.pathname.match(/^\/analyses\/([^/]+)$/)?.[1])} />
  } catch {
    return (
      <>
        <h1>Page not found</h1>
        <a href="/">Return to uploads</a>
      </>
    )
  }
}
createRoot(document.getElementById('root')!).render(
  <Boundary>
    <header>
      <div className="row spread">
        <a href="/">
          <svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">
            <rect width="30" height="30" rx="7" fill="var(--accent)" />
            <path d="M4 16h5l3-9 5 16 3-10 2 3h4" stroke="var(--on)" fill="none" strokeWidth="2" />
          </svg>
          Packet Lab Analyzer
        </a>
        <Theme />
      </div>
    </header>
    <main>
      <Page />
    </main>
    <dialog id="access" aria-label="Access required">
      <h2>Access required</h2>
      <p role="alert" />
      <label>
        Access key
        <input
          type="password"
          autoComplete="off"
          maxLength={512}
          onKeyDown={(e) => {
            if (e.key === 'Enter') e.currentTarget.closest('dialog')?.close('ok')
          }}
        />
      </label>
      <div className="row">
        <button onClick={(e) => e.currentTarget.closest('dialog')?.close()}>Cancel</button>
        <button className="primary" onClick={(e) => e.currentTarget.closest('dialog')?.close('ok')}>
          Continue
        </button>
      </div>
    </dialog>
  </Boundary>,
)
