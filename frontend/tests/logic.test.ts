import { test, expect, vi, afterEach } from 'vitest'
import all from '../fixtures/all.json'
import { fmt, time, ticks, matches, bounds } from '../src/logic'
import { result, created, status } from '../src/schema'
import { historyList, update } from '../src/api'
const r = result(all)
afterEach(() => vi.unstubAllGlobals())
test('seconds outside Date range and negative timestamps', () => {
  expect(time(1e16)).toBe('10000000000000000 s')
  expect(time(-1)).toBe('-1 s')
  expect(time(0)).toContain('1970')
  expect(fmt(1234.56789)).toBe('1,234.568')
})
test('all detectors have matching explanations', () => {
  expect(new Set(r.findings.map((f) => f.type)).size).toBe(11)
  expect(r.findings.every((f) => f.detail.key === f.key)).toBe(true)
})
test('reject malformed data', () => {
  for (const bad of [
    { summary: null },
    { talkers: [{}] },
    { explanation: { ...all.explanation, per_finding: [] } },
    { timeline_buckets: Array(121).fill(all.timeline_buckets[0]) },
    { findings: [{ ...all.findings[0], severity: 'other' }] },
  ])
    expect(() => result({ ...all, ...bad })).toThrow()
  expect(() => created({ ...all, status: 'queued', delete_token: 'x' })).toThrow()
  expect(() => status({ ...all, status: 'processing' })).toThrow()
})
test('half-open buckets and inclusive finding endpoints', () => {
  const f = { ...r.findings[0], first_ts: 10, last_ts: 12 }
  expect(matches(f, '', '', [9, 10])).toBe(false)
  expect(matches(f, '', '', [12, 13])).toBe(true)
  expect(matches(f, '', '', [10, 11])).toBe(true)
  expect(matches(f, 'low', '', [10, 11])).toBe(false)
  expect(matches(f, '', 'other')).toBe(false)
})
test('reverse selections', () => {
  const b = r.timeline_buckets
  expect(bounds(b, [4, 1])).toEqual([b[1].start_ts, b[4].end_ts])
})
test('rounded ticks cover the domain', () => {
  expect(ticks(0)).toEqual([0, 1])
  expect(ticks(197)).toEqual([0, 50, 100, 150, 200])
  expect(ticks(12345).at(-1)).toBeGreaterThanOrEqual(12345)
})
test('storage survives malformed entries and deletion', () => {
  let raw = 'bad'
  vi.stubGlobal('localStorage', {
    getItem: () => raw,
    setItem: (_: string, s: string) => (raw = s),
  })
  expect(historyList()).toEqual([])
  const row = {
    id: r.id,
    filename: 'demo',
    delete_token: 'b'.repeat(64),
    created_at: r.created_at,
    expires_at: r.expires_at,
  }
  raw = JSON.stringify([null, row, { ...row, id: 'invalid' }])
  expect(historyList()).toEqual([row])
  update(r.id)
  expect(historyList()).toEqual([])
  update(r.id, row)
  expect(historyList()).toEqual([row])
})
test('blocked storage', () => {
  vi.stubGlobal('localStorage', undefined)
  expect(historyList()).toEqual([])
  expect(update('x')).toBe(false)
})
