type Reader<T> = (value: unknown) => T
function check(ok: unknown): asserts ok {
  if (!ok) throw Error('Unexpected server response. Please try again.')
}
function record(v: unknown): asserts v is Record<string, unknown> {
  check(v && typeof v === 'object' && !Array.isArray(v))
}
function shape<S extends Record<string, Reader<unknown>>>(fields: S) {
  return (v: unknown) => {
    record(v)
    return Object.fromEntries(Object.entries(fields).map(([k, read]) => [k, read(v[k])])) as {
      [K in keyof S]: ReturnType<S[K]>
    }
  }
}
function list<T>(read: Reader<T>, max: number) {
  return (v: unknown): T[] => {
    check(Array.isArray(v) && v.length <= max)
    return v.map(read)
  }
}
function string(v: unknown) {
  check(typeof v === 'string' && v.length <= 16384)
  return v
}
function number(v: unknown) {
  check(typeof v === 'number' && Number.isFinite(v))
  return v
}
function count(v: unknown) {
  const n = number(v)
  // The backend allows 2^53 itself, one more than a safe integer.
  check(n >= 0 && n <= 2 ** 53 && Number.isInteger(n))
  return n
}
function bool(v: unknown) {
  check(typeof v === 'boolean')
  return v
}
function choice<const T extends readonly string[]>(...options: T) {
  return (v: unknown) => {
    check(options.includes(string(v)))
    return v as T[number]
  }
}
function date(v: unknown) {
  const s = string(v)
  check(Number.isFinite(Date.parse(s)))
  return s
}
export function id(v: unknown) {
  const s = string(v)
  check(/^[a-f0-9]{32}$/.test(s))
  return s
}
function token(v: unknown) {
  const s = string(v)
  check(/^[a-f0-9]{64}$/.test(s))
  return s
}
const meta = { id, created_at: date, expires_at: date }
export const recent = shape({ ...meta, filename: string, delete_token: token })
export type Recent = ReturnType<typeof recent>
export const created = shape({ ...meta, delete_token: token, status: choice('queued') })
export const config = shape({
  max_upload_bytes: count,
  retention_days: count,
  max_packets: count,
  llm_enabled: bool,
})
export const demos = list(
  shape({
    name: (v) => {
      const s = string(v)
      check(/^[\w.-]+$/.test(s) && s !== '.' && s !== '..')
      return s
    },
    title: string,
    description: string,
  }),
  100,
)
export const stages = ['queued', 'parsing', 'detecting', 'explaining'] as const
export const status = shape({
  ...meta,
  status: choice(...stages, 'done', 'failed'),
  stage: string,
  percent: (v) => {
    const n = count(v)
    check(n <= 100)
    return n
  },
  error: (v) => (v == null ? null : shape({ code: string, message: string })(v)),
})
export const levels = ['high', 'medium', 'low'] as const
export type Level = (typeof levels)[number]
type Value = string | number | boolean | null | Value[] | { [k: string]: Value }
function value(v: unknown, depth = 0): Value {
  check(depth <= 6)
  if (v === null || typeof v === 'boolean') return v
  if (typeof v === 'string') return string(v)
  if (typeof v === 'number') return number(v)
  if (Array.isArray(v)) return list((x) => value(x, depth + 1), 100)(v)
  record(v)
  const entries = Object.entries(v)
  check(entries.length <= 100)
  return Object.fromEntries(entries.map(([k, x]) => [string(k), value(x, depth + 1)]))
}
const identity = { type: string, key: string }
const source = choice('rule_based', 'llm')
const interval = { start_ts: number, end_ts: number }
const volume = { packets: count, bytes: count }
const finding = shape({
  ...identity,
  severity: choice(...levels),
  title: string,
  count,
  first_ts: number,
  last_ts: number,
  evidence_truncated: bool,
  evidence: (v) => {
    record(v)
    return value(v)
  },
})
export type Finding = ReturnType<typeof finding>
const report = shape({
  ...meta,
  summary: shape({
    packets_parsed: count,
    total_wire_bytes: count,
    duration_s: number,
    first_ts: number,
    last_ts: number,
    out_of_order_timestamps: count,
    finding_counts_by_severity: shape({ high: count, medium: count, low: count }),
  }),
  truncation: shape({
    packets_truncated: bool,
    protocols_truncated: bool,
    total_protocols: count,
    talkers_truncated: bool,
    total_talkers: count,
    conversations_truncated: bool,
    total_conversations: count,
    findings_truncated: bool,
    total_findings: count,
  }),
  warnings: list(string, 32),
  findings: list(finding, 200),
  timeline_buckets: list(shape({ ...interval, ...volume, anomaly_events: count }), 120),
  protocols: list(
    shape({
      ...volume,
      name: string,
      layer: choice('L2', 'L3', 'L4', 'L7'),
      percent_packets: number,
    }),
    25,
  ),
  talkers: list(
    shape({
      ip: string,
      tx_packets: count,
      rx_packets: count,
      tx_bytes: count,
      rx_bytes: count,
      total_packets: count,
      total_bytes: count,
    }),
    50,
  ),
  conversations: list(
    shape({
      ...interval,
      protocol: string,
      src_ip: string,
      dst_ip: string,
      src_port: count,
      dst_port: count,
      packets_a_to_b: count,
      packets_b_to_a: count,
      bytes_a_to_b: count,
      bytes_b_to_a: count,
      total_bytes: count,
    }),
    100,
  ),
  explanation: shape({
    source,
    provider: (v) => (v == null ? null : string(v)),
    summary: string,
    per_finding: list(
      shape({
        ...identity,
        source,
        plain_english: string,
        troubleshooting_steps: list(string, 32),
      }),
      200,
    ),
  }),
})
export function result(v: unknown) {
  const r = report(v)
  const explanations = new Map(r.explanation.per_finding.map((e) => [e.type + '|' + e.key, e]))
  return {
    ...r,
    findings: r.findings.map((f) => {
      const detail = explanations.get(f.type + '|' + f.key)
      check(detail)
      return { ...f, detail }
    }),
  }
}
export type Report = ReturnType<typeof result>
export type Bucket = Report['timeline_buckets'][number]
