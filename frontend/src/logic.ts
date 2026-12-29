import type { Bucket, Finding } from './schema'
const numbers = new Intl.NumberFormat('en-US', { maximumFractionDigits: 3 })
export const fmt = (n: number) => numbers.format(n)
export const date = (s: string) =>
  new Date(s).toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' })
export function time(n: number) {
  const d = new Date(n * 1000)
  return n < 0 || isNaN(d.getTime()) ? n + ' s' : d.toISOString().replace('T', ' ')
}
export function ticks(max: number) {
  const unit = 10 ** Math.floor(Math.log10(Math.max(1, max / 4)))
  const step = ([1, 2, 5, 10].find((n) => n * unit >= max / 4) ?? 10) * unit
  return Array.from({ length: Math.max(1, Math.ceil(max / step)) + 1 }, (_, i) => i * step)
}
export type Range = [number, number]
export function bounds(b: Bucket[], [a, z]: Range): Range {
  return [b[Math.min(a, z)].start_ts, b[Math.max(a, z)].end_ts]
}
export function matches(f: Finding, severity: string, type: string, range?: Range) {
  return (
    (!severity || f.severity === severity) &&
    (!type || f.type === type) &&
    (!range || (f.first_ts < range[1] && f.last_ts >= range[0]))
  )
}
const terms: Record<string, string> = {
  ip: 'IP',
  ips: 'IPs',
  mac: 'MAC',
  macs: 'MACs',
  vlan: 'VLAN',
  tcp: 'TCP',
  arp: 'ARP',
  snmp: 'SNMP',
  rst: 'RST',
  dns: 'DNS',
  tpid: 'TPID',
  tpids: 'TPIDs',
  vid: 'VLAN ID',
  dst: 'destination',
  src: 'source',
  garp: 'gratuitous ARP',
  pdu: 'PDU',
  id: 'ID',
  seqs: 'sequence numbers',
  ts: 'time',
  retrans: 'retransmission',
  s: '(seconds)',
  '10s': '10-second',
}
export function human(key: string) {
  if (key.includes(':') || /^\d+$/.test(key)) return key
  const words = key
    .split('_')
    .map((k) => (Object.hasOwn(terms, k) ? terms[k] : k))
    .join(' ')
  return words.charAt(0).toUpperCase() + words.slice(1)
}
