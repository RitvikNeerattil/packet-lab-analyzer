import { useState, type ReactNode } from 'react'
import { bounds, fmt, ticks, type Range } from './logic'
import { levels, type Level, type Report } from './schema'
export function Severity({ level, marker = false }: { level: Level; marker?: boolean }) {
  return (
    <span className={'severity ' + level}>
      <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
        {level === 'high' ? (
          <polygon points="5,1 11,1 15,5 15,11 11,15 5,15 1,11 1,5" />
        ) : level === 'medium' ? (
          <polygon points="8,1 15,14 1,14" stroke="currentColor" strokeWidth="1.4" />
        ) : (
          <circle cx="8" cy="8" r="6" />
        )}
      </svg>
      <span className={marker ? 'sr' : ''}>{level}</span>
    </span>
  )
}
export function Table({
  name,
  columns,
  rows,
  sort = false,
}: {
  name: string
  columns: string[]
  rows: (number | string)[][]
  sort?: boolean
}) {
  const [index, by] = useState(-1),
    [dir, direction] = useState(1)
  const sorted =
    index < 0
      ? rows
      : rows.toSorted(
          (a, b) =>
            dir *
            (typeof a[index] === 'number'
              ? Number(a[index]) - Number(b[index])
              : String(a[index]).localeCompare(String(b[index]), 'en', { numeric: true })),
        )
  return (
    <div className="scroll" role="region" aria-label={name} tabIndex={0}>
      <table>
        <thead>
          <tr>
            {columns.map((c, i) => (
              <th
                scope="col"
                key={c}
                className={typeof rows[0]?.[i] === 'number' ? 'number' : undefined}
                aria-sort={
                  !sort ? undefined : index !== i ? 'none' : dir === 1 ? 'ascending' : 'descending'
                }
              >
                {sort ? (
                  <button
                    onClick={() => {
                      direction(index === i ? -dir : 1)
                      by(i)
                    }}
                  >
                    {c}{' '}
                    <span aria-hidden="true">{index === i ? (dir === 1 ? '↑' : '↓') : '↕'}</span>
                  </button>
                ) : (
                  c
                )}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((r, i) => (
            <tr key={i}>
              {r.map((v, j) => (
                <td key={j} className={typeof v === 'number' ? 'number' : undefined}>
                  {typeof v === 'number' ? fmt(v) : v}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
function Chart({
  title,
  actions,
  children,
  table,
}: {
  title: string
  actions?: ReactNode
  children: ReactNode
  table: ReactNode
}) {
  const [tab, set] = useState(false)
  return (
    <section>
      <div className="row spread">
        <h2>{title}</h2>
        <div className="row">
          {!tab && actions}
          <button onClick={() => set(!tab)}>Show as {tab ? 'chart' : 'table'}</button>
        </div>
      </div>
      {tab ? table : children}
    </section>
  )
}
export function Timeline({
  data,
  findings,
  range,
  select,
}: {
  data: Report
  findings: Report['findings']
  range?: Range
  select: (r?: Range) => void
}) {
  const b = data.timeline_buckets
  const [metric, set] = useState<'packets' | 'bytes'>('packets')
  const [active, move] = useState(0),
    [pointed, show] = useState(false),
    [used, reveal] = useState(false)
  const [anchor, drag] = useState<number>()
  if (!b.length)
    return (
      <section>
        <h2>Traffic timeline</h2>No packets recorded.
      </section>
    )
  const axis = ticks(Math.max(...b.map((x) => x[metric])))
  const max = axis.at(-1)!
  const start = b[0].start_ts
  const label = (i: number) => fmt(b[i].start_ts - start) + '–' + fmt(b[i].end_ts - start) + ' s'
  const starts = b.map((bucket) =>
    findings.filter((f) => f.first_ts >= bucket.start_ts && f.first_ts < bucket.end_ts),
  )
  const highest = starts.map((list) => levels.find((l) => list.some((f) => f.severity === l)))
  const selected = range && bounds(b, range)
  const inRange = (i: number) =>
    !!selected && b[i].end_ts > selected[0] && b[i].start_ts < selected[1]
  const info = (i: number) =>
    label(i) +
    ' · ' +
    fmt(b[i][metric]) +
    ' ' +
    metric +
    ' · ' +
    (starts[i].length === 1 ? '1 finding starts' : starts[i].length + ' findings start') +
    (highest[i] ? ', highest severity ' + highest[i] : '')
  const point = (i: number) => {
    move(i)
    show(true)
    reveal(true)
  }
  return (
    <Chart
      title="Traffic timeline"
      actions={
        <div className="switch">
          {(['packets', 'bytes'] as const).map((m) => (
            <button aria-pressed={metric === m} key={m} onClick={() => set(m)}>
              {m}
            </button>
          ))}
        </div>
      }
      table={
        <Table
          name="Traffic timeline"
          columns={['Elapsed', 'Packets', 'Bytes', 'Finding starts', 'Highest severity']}
          rows={b.map((x, i) => [
            label(i),
            x.packets,
            x.bytes,
            starts[i].length,
            highest[i] || '—',
          ])}
        />
      }
    >
      <p className="muted" id="help">
        Select a column to filter findings. Drag or Shift-select for a range. Use arrows, Enter and
        Escape with the keyboard.
      </p>
      <div className="plot">
        {axis.map((n) => (
          <div key={n} className="grid" style={{ bottom: (n / max) * 100 + '%' }}>
            <span>{fmt(n)}</span>
          </div>
        ))}
        <div
          role="slider"
          tabIndex={0}
          aria-label="Traffic bucket"
          aria-describedby="help"
          aria-valuemin={1}
          aria-valuemax={b.length}
          aria-valuenow={active + 1}
          aria-valuetext={info(active) + (inRange(active) ? ', selected' : '')}
          className="bars"
          onFocus={() => point(active)}
          onBlur={() => show(false)}
          onPointerLeave={() => {
            if (anchor === undefined) show(false)
          }}
          onKeyDown={(e) => {
            const delta = ['ArrowRight', 'ArrowUp'].includes(e.key)
              ? 1
              : ['ArrowLeft', 'ArrowDown'].includes(e.key)
                ? -1
                : 0
            if (delta || ['Home', 'End'].includes(e.key)) {
              const i =
                e.key === 'Home'
                  ? 0
                  : e.key === 'End'
                    ? b.length - 1
                    : Math.min(b.length - 1, Math.max(0, active + delta))
              if (e.shiftKey) select([range?.[0] ?? active, i])
              point(i)
            } else if (e.key === 'Enter') select([e.shiftKey && range ? range[0] : active, active])
            else if (e.key === 'Escape') select()
            else return
            e.preventDefault()
          }}
          onPointerDown={(e) => {
            if (e.button !== 0) return
            const i = position(e.currentTarget, e.clientX, b.length)
            e.currentTarget.setPointerCapture(e.pointerId)
            point(i)
            drag(e.shiftKey && range ? range[0] : i)
          }}
          onPointerMove={(e) => {
            const i = position(e.currentTarget, e.clientX, b.length)
            point(i)
            if (anchor !== undefined) select([anchor, i])
          }}
          onPointerCancel={() => drag(undefined)}
          onPointerUp={(e) => {
            if (anchor !== undefined)
              select([anchor, position(e.currentTarget, e.clientX, b.length)])
            drag(undefined)
          }}
        >
          {b.map((x, i) => (
            <div
              key={i}
              className={
                'bucket ' +
                (inRange(i) ? 'selected ' : '') +
                (pointed && active === i ? 'active' : '')
              }
            >
              <i style={{ height: (x[metric] / max) * 100 + '%' }} />
              {highest[i] && <Severity marker level={highest[i]} />}
            </div>
          ))}
        </div>
        {/* Stays after the pointer leaves, and covers nothing. */}
        {used && <div className="readout">{info(active)}</div>}
      </div>
      <div className="axis">
        <span>0 s</span>
        <span>{fmt((b.at(-1)!.end_ts - start) / 2)} s</span>
        <span>{fmt(b.at(-1)!.end_ts - start)} s</span>
      </div>
      <div className="row legend">
        Finding starts{' '}
        {levels.map((l) => (
          <Severity level={l} key={l} />
        ))}
      </div>
    </Chart>
  )
}
function position(el: HTMLElement, x: number, n: number) {
  const box = el.getBoundingClientRect()
  return Math.max(0, Math.min(n - 1, Math.floor(((x - box.left) / box.width) * n)))
}
export function Protocols({ data }: { data: Report }) {
  const p = data.protocols
  return (
    <Chart
      title="Protocols"
      table={
        <Table
          name="Protocols"
          columns={['Layer', 'Protocol', 'Packets', 'Bytes', 'Packets (%)']}
          rows={p.map((x) => [x.layer, x.name, x.packets, x.bytes, x.percent_packets])}
        />
      }
    >
      <p className="muted">
        Packets and their share of the capture. A packet can appear in multiple layers, so compare
        within one layer. Port-based L7 names are estimates.
      </p>
      <div className="layers">
        {['L2', 'L3', 'L4', 'L7'].map((layer) => (
          <div key={layer}>
            <h3>{layer}</h3>
            {p
              .filter((x) => x.layer === layer)
              .map((x) => (
                <div key={x.name} className="protocol">
                  <span>{x.name}</span>
                  <div>
                    <i style={{ width: x.percent_packets + '%' }} />
                  </div>
                  <span className="muted">{fmt(x.packets)}</span>
                  <span>{fmt(x.percent_packets)}%</span>
                </div>
              ))}
            {!p.some((x) => x.layer === layer) && <span className="muted">No traffic</span>}
          </div>
        ))}
      </div>
    </Chart>
  )
}
