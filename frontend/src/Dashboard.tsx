import { useState } from 'react'
import { Protocols, Severity, Table, Timeline } from './Charts'
import { bounds, fmt, human, matches, time, type Range } from './logic'
import { levels, type Finding, type Report } from './schema'
function Warnings({ data: d }: { data: Report }) {
  const t = d.truncation
  const notes = d.warnings.map((w) => {
    const [code, item] = w.split(':')
    if (code === 'CAPTURE_CUT_SHORT') return 'The capture ended in an incomplete record.'
    if (code === 'STATS_INCOMPLETE')
      return (item ? human(item) : 'Some') + ' statistics are incomplete. Totals are lower bounds.'
    if (code === 'DETECTOR_INCOMPLETE')
      return (item ? human(item) : 'Some') + ' checks reached a limit and may have missed findings.'
    return human(w)
  })
  if (t.packets_truncated)
    notes.push('Only the first ' + fmt(d.summary.packets_parsed) + ' packets were analyzed.')
  for (const k of ['talkers', 'conversations', 'protocols', 'findings'] as const) {
    if (t[`${k}_truncated`])
      notes.push('Showing ' + d[k].length + ' of ' + fmt(t[`total_${k}`]) + ' ' + k + '.')
  }
  if (d.findings.some((f) => f.evidence_truncated))
    notes.push('Some evidence lists were shortened.')
  if (d.summary.out_of_order_timestamps)
    notes.push(fmt(d.summary.out_of_order_timestamps) + ' timestamps went backwards.')
  return notes.length ? (
    <aside className="notice">
      <strong>Analysis limits</strong> {notes.join(' ')}
    </aside>
  ) : null
}
const labels: Record<string, string> = {
  qname: 'Queried name',
  rcode: 'DNS response code',
  qtypes: 'Query types',
  sample_dsts: 'Sample destinations',
  peak_10s_count: 'Peak count in 10 seconds',
  uses_default_community: 'Uses default SNMP community',
  unrecovered_at_end: 'Window still closed at end',
  arp_overlap: 'Shared ARP addresses',
  opcodes: 'Operation codes',
}
function Evidence({ v, name = '' }: { v: Finding['evidence']; name?: string }) {
  if (v === null) return '—'
  if (Array.isArray(v))
    return (
      <ul>
        {v.map((x, i) => (
          <li key={i}>
            <Evidence v={x} name={name} />
          </li>
        ))}
      </ul>
    )
  if (typeof v === 'object')
    return (
      <table className="evidence">
        <tbody>
          {Object.entries(v).map(([k, x]) => (
            <tr key={k}>
              <th scope="row">{Object.hasOwn(labels, k) ? labels[k] : human(k)}</th>
              <td>
                <Evidence v={x} name={k} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    )
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'number') {
    if (name.endsWith('_ts')) return time(v)
    if (name.endsWith('_rate')) return fmt(v * 100) + '%'
    if (name.includes('seq') || name.endsWith('id') || /(^|_)port$/.test(name)) return String(v)
    return fmt(v)
  }
  return v
}
function Source({ source, provider }: { source: string; provider: string | null }) {
  return (
    <span className="badge">
      {source === 'llm' ? 'AI explained · ' + (provider || 'Unknown provider') : 'Rule-based'}
    </span>
  )
}
function Card({ f, provider }: { f: Report['findings'][number]; provider: string | null }) {
  const [open, set] = useState(false)
  return (
    <details onToggle={(e) => set(e.currentTarget.open)}>
      <summary>
        <Severity level={f.severity} /> <strong>{f.title}</strong>
      </summary>
      {open && (
        <div className="detail">
          <code>{f.key}</code>
          <p>
            <Source source={f.detail.source} provider={provider} /> {f.detail.plain_english}
          </p>
          <h3>Troubleshooting</h3>
          <ol>
            {f.detail.troubleshooting_steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
          <p>
            First {time(f.first_ts)} · Last {time(f.last_ts)} · Count {fmt(f.count)}
          </p>
          <h3>Evidence {f.evidence_truncated && '(partial)'}</h3>
          <Evidence v={f.evidence} />
        </div>
      )}
    </details>
  )
}
function endpoint(ip: string, port: number) {
  return (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port
}
function Hosts({ data: d }: { data: Report }) {
  const [talkers, set] = useState(true)
  return (
    <section>
      <div className="switch">
        <button aria-pressed={talkers} onClick={() => set(true)}>
          Top talkers
        </button>
        <button aria-pressed={!talkers} onClick={() => set(false)}>
          Conversations
        </button>
      </div>
      {talkers ? (
        <Table
          key="hosts"
          sort
          name="Top talkers"
          columns={[
            'IP address',
            'TX packets',
            'RX packets',
            'TX bytes',
            'RX bytes',
            'Packets',
            'Bytes',
          ]}
          rows={d.talkers.map((x) => [
            x.ip,
            x.tx_packets,
            x.rx_packets,
            x.tx_bytes,
            x.rx_bytes,
            x.total_packets,
            x.total_bytes,
          ])}
        />
      ) : (
        <Table
          key="flows"
          sort
          name="Conversations"
          columns={[
            'Protocol',
            'Endpoint A',
            'Endpoint B',
            'Packets A → B',
            'Packets B → A',
            'Bytes A → B',
            'Bytes B → A',
            'Bytes',
            'Duration (s)',
          ]}
          rows={d.conversations.map((x) => [
            x.protocol,
            endpoint(x.src_ip, x.src_port),
            endpoint(x.dst_ip, x.dst_port),
            x.packets_a_to_b,
            x.packets_b_to_a,
            x.bytes_a_to_b,
            x.bytes_b_to_a,
            x.total_bytes,
            x.end_ts - x.start_ts,
          ])}
        />
      )}
    </section>
  )
}
export function Dashboard({ data: d }: { data: Report }) {
  const [severity, level] = useState(''),
    [type, kind] = useState('')
  const [range, select] = useState<Range>()
  const b = d.timeline_buckets,
    s = d.summary
  const span = range && bounds(b, range)
  const chosen = d.findings.filter((f) => matches(f, severity, type))
  const filtered = chosen.filter((f) => matches(f, '', '', span))
  const period = span
    ? fmt(span[0] - b[0].start_ts) + '–' + fmt(span[1] - b[0].start_ts) + ' s'
    : 'All times'
  return (
    <>
      <Warnings data={d} />
      <section>
        <Source {...d.explanation} />
        <p>{d.explanation.summary}</p>
        <div className="stats">
          {[
            ['Packets parsed', fmt(s.packets_parsed)],
            ['Wire bytes', fmt(s.total_wire_bytes)],
            ['Duration', fmt(s.duration_s) + ' s'],
          ].map(([k, v]) => (
            <div key={k}>
              {k}
              <strong>{v}</strong>
            </div>
          ))}
          <div>
            Findings
            <div className="row">
              {levels.map((l) => (
                <span key={l}>
                  <Severity level={l} /> <b>{s.finding_counts_by_severity[l]}</b>
                </span>
              ))}
            </div>
          </div>
        </div>
        <div className="muted">
          Capture {time(s.first_ts)} – {time(s.last_ts)}
        </div>
      </section>
      <div className="row filters">
        <label>
          Severity
          <select value={severity} onChange={(e) => level(e.target.value)}>
            <option value="">All severities</option>
            {levels.map((l) => (
              <option key={l} value={l}>
                {human(l)}
              </option>
            ))}
          </select>
        </label>
        <label>
          Finding type
          <select value={type} onChange={(e) => kind(e.target.value)}>
            <option value="">All types</option>
            {[...new Set(d.findings.map((f) => f.type))].map((t) => (
              <option key={t} value={t}>
                {human(t)}
              </option>
            ))}
          </select>
        </label>
        <span>{period}</span>
        <button
          onClick={() => {
            select(undefined)
            kind('')
            level('')
          }}
        >
          Clear filters
        </button>
      </div>
      <Timeline data={d} findings={chosen} range={range} select={select} />
      <section>
        <h2>
          Findings{' '}
          <span className="muted" aria-live="polite">
            {filtered.length} of {d.findings.length}
            <span className="sr"> findings shown, time range: {period}</span>
          </span>
        </h2>
        {filtered.map((f) => (
          <Card key={f.type + '|' + f.key} f={f} provider={d.explanation.provider} />
        ))}
        {!d.findings.length ? (
          <p>
            Nothing was detected. This covers only the listed checks for TCP retransmissions, zero
            windows and reset storms, duplicate IPs, gratuitous ARP and spoofing, double tags, VLAN
            mismatches and reserved IDs, SNMP traps and DNS failures.
          </p>
        ) : (
          !filtered.length && <p>No findings match these filters.</p>
        )}
      </section>
      <Protocols data={d} />
      <Hosts data={d} />
    </>
  )
}
