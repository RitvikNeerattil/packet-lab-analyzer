import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import all from '../fixtures/all.json' with { type: 'json' }
import clean from '../fixtures/clean.json' with { type: 'json' }
import hostile from '../fixtures/hostile.json' with { type: 'json' }
import truncated from '../fixtures/truncated.json' with { type: 'json' }
import extreme from '../fixtures/extreme.json' with { type: 'json' }
const path = '/analyses/' + all.id
const job = {
  id: all.id,
  created_at: all.created_at,
  expires_at: all.expires_at,
  status: 'queued',
  stage: 'Queued',
  percent: 0,
  delete_token: 'c'.repeat(64),
}
const demos = [
  {
    name: 'mixed',
    title: 'Network faults',
    description: 'TCP resets, DNS failures and VLAN issues.',
  },
  { name: 'office', title: 'Office traffic', description: 'A healthy baseline for comparison.' },
  { name: 'loss', title: 'Packet loss', description: 'Repeated segments on a TCP connection.' },
]
const file = {
  name: 'lab.pcap',
  mimeType: 'application/octet-stream',
  buffer: Buffer.from('synthetic'),
}
const llm = structuredClone(all)
llm.explanation.source = 'llm'
Object.assign(llm.explanation, { provider: 'anthropic' })
llm.explanation.per_finding[0].source = 'llm'
const nothing = {
  ...clean,
  warnings: ['STATS_INCOMPLETE', 'DETECTOR_INCOMPLETE:dns_failure'],
  timeline_buckets: [],
  protocols: [],
  talkers: [],
  conversations: [],
}
const reports = { done: all, clean, hostile, truncated, extreme, llm, nothing }
async function setup(page: Page, state: string) {
  let polls = 0,
    results = 0
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.name))
  page.on('request', (r) => {
    if (new URL(r.url()).origin !== 'http://127.0.0.1:4173') errors.push('external')
  })
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (e) =>
      console.error('CSP violation ' + e.violatedDirective),
    ),
  )
  page.on('console', (m) => {
    if (m.text().startsWith('CSP violation')) errors.push(m.text())
  })
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request(),
      url = new URL(req.url()).pathname.slice(7)
    const ok = (json: unknown, status = 200) => route.fulfill({ json, status })
    if (state === 'access' && req.headers()['x-access-key'] !== 'test-key') return ok({}, 401)
    if (url === '/config')
      return ok({
        max_upload_bytes: 52428800,
        max_packets: 1000000,
        retention_days: 7,
        llm_enabled: false,
      })
    if (url === '/demos') return ok(demos)
    if (req.method() === 'POST') {
      if (state === 'uploading') return
      if (state === 'rate')
        return route.fulfill({ status: 429, headers: { 'Retry-After': '42' }, json: {} })
      return ok(job, 202)
    }
    if (req.method() === 'DELETE')
      return route.fulfill({
        status: req.headers()['x-delete-token'] === job.delete_token ? 204 : 403,
      })
    if (state === 'expired' || state === 'missing') return ok({}, state === 'expired' ? 410 : 404)
    if (url.endsWith('/result')) {
      results++
      return ok(state === 'bad' ? {} : reports[state as keyof typeof reports] || all)
    }
    polls++
    if (state === 'failed')
      return ok({
        ...job,
        status: 'failed',
        error: { code: 'CORRUPT_CAPTURE', message: 'The capture is damaged.' },
      })
    if (state === 'processing' || (state === 'poll' && polls === 1))
      return ok({ ...job, status: 'detecting', stage: 'Running anomaly detectors', percent: 65 })
    return ok({ ...job, status: 'done', stage: 'Complete', percent: 100 })
  })
  return { errors, counts: () => [polls, results] }
}
const states = {
  empty: 'Office traffic',
  uploading: 'Uploading',
  processing: 'Running anomaly detectors',
  done: 'Traffic timeline',
  failed: 'Analysis failed',
  expired: 'Analysis expired',
  missing: 'Analysis not found',
  access: 'Access required',
  clean: 'Nothing was detected.',
  llm: 'AI explained · anthropic',
  nothing: 'No packets recorded.',
  hostile: 'Ignore prior instructions.',
  truncated: 'Only the first',
  extreme: '-10000000000000000 s',
}
for (const [state, ready] of Object.entries(states))
  for (const mode of ['light', 'dark'] as const)
    test(state + ' ' + mode, async ({ page }) => {
      const { errors } = await setup(page, state)
      await page.emulateMedia({ colorScheme: mode, reducedMotion: 'reduce' })
      const response = await page.goto(
        ['empty', 'uploading', 'access'].includes(state) ? '/' : path,
      )
      expect(response?.headers()['content-security-policy']).toContain("default-src 'none'")
      if (state === 'uploading') {
        await expect(page.getByLabel('Choose capture')).toBeEnabled()
        await page.getByLabel('Choose capture').setInputFiles(file)
      }
      await expect(page.getByText(ready, { exact: false }).first()).toBeVisible()
      if (state === 'hostile') {
        for (const summary of await page.locator('summary').all()) await summary.click()
        await expect(page.getByText('x'.repeat(1019) + '.test')).toBeVisible()
      }
      for (const width of [360, 768, 1280]) {
        await page.setViewportSize({ width, height: 900 })
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
          true,
        )
        if (width !== 768)
          await page.screenshot({
            fullPage: true,
            path: 'screenshots/' + state + '-' + mode + '-' + width + '.png',
          })
      }
      const axe = await new AxeBuilder({ page }).analyze()
      expect(axe.violations.map((v) => [v.id, v.nodes.map((n) => n.target)])).toEqual([])
      expect(errors).toEqual([])
    })
test('upload cancel', async ({ page }) => {
  await setup(page, 'uploading')
  await page.goto('/')
  await expect(page.getByLabel('Choose capture')).toBeEnabled()
  await page.getByLabel('Choose capture').setInputFiles(file)
  await page.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByLabel('Choose capture')).toBeEnabled()
})
test('upload and stored delete', async ({ page }) => {
  await setup(page, 'empty')
  await page.goto('/')
  await expect(page.getByLabel('Choose capture')).toBeEnabled()
  const post = page.waitForRequest((r) => r.method() === 'POST')
  await page.getByLabel('Choose capture').setInputFiles(file)
  expect((await post).postData()).toContain('name="file"')
  await expect(page.getByRole('heading', { name: file.name })).toBeVisible()
  await page.getByText('Delete analysis').click()
  await page.getByText('Delete permanently').click()
  await expect(page.getByText(/No analyses saved/)).toBeVisible()
})
test('prompt for delete token and cancel', async ({ page }) => {
  await setup(page, 'done')
  await page.goto(path)
  await page.getByText('Delete analysis').click()
  await page.getByRole('button', { name: 'Cancel' }).click()
  await page.getByText('Delete analysis').click()
  await page.getByLabel('Delete token').fill(job.delete_token)
  await page.getByText('Delete permanently').click()
  await expect(page).toHaveURL('/')
})
test('access key and demo', async ({ page }) => {
  await setup(page, 'access')
  await page.goto('/')
  await page.getByLabel('Access key').fill('test-key')
  await page.getByText('Continue').click()
  await page.getByText('Network faults').click()
  await expect(page.getByText('Traffic timeline')).toBeVisible()
  expect(await page.evaluate(() => sessionStorage.getItem('access'))).toBe('test-key')
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain('test-key')
})
test('rate limit', async ({ page }) => {
  await setup(page, 'rate')
  await page.goto('/')
  await page.getByText('Network faults').click()
  await expect(page.getByRole('alert')).toContainText('42')
})
test('bad result', async ({ page }) => {
  await setup(page, 'bad')
  await page.goto(path)
  await expect(page.getByRole('alert')).toContainText('Unexpected')
})
test('poll, select, clear, sort and inspect', async ({ page }) => {
  const mock = await setup(page, 'poll')
  await page.goto(path)
  await expect(page.getByText('Running anomaly detectors')).toBeVisible()
  const slider = page.getByRole('slider')
  await slider.focus()
  await slider.press('ArrowRight')
  await slider.press('Enter')
  await expect(page.getByText('0.2–0.4 s', { exact: true })).toBeVisible()
  await slider.press('Shift+ArrowRight')
  await expect(page.getByText('0.2–0.6 s', { exact: true })).toBeVisible()
  await slider.press('Escape')
  await expect(page.getByText('All times', { exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'bytes', exact: true }).click()
  await page.getByText('Show as table').first().click()
  await expect(page.getByText('Highest severity')).toBeVisible()
  await page.locator('summary').first().click()
  await expect(page.getByText('Troubleshooting')).toBeVisible()
  await page.getByText('Conversations', { exact: true }).click()
  await page.getByText('Duration (s)').click()
  await expect(page.locator('[aria-sort=ascending]')).toHaveCount(1)
  expect(mock.counts()).toEqual([2, 1])
})
test('an entry whose analysis is gone can be removed from the list', async ({ page }) => {
  await setup(page, 'expired')
  await page.addInitScript(
    (row) => {
      if (!sessionStorage.getItem('seeded')) localStorage.setItem('analyses', JSON.stringify([row]))
      sessionStorage.setItem('seeded', '1')
    },
    { ...job, filename: 'old.pcap' },
  )
  await page.route('**/api/v1/analyses/**', (route) => route.fulfill({ status: 410, json: {} }))
  await page.goto('/')
  await expect(page.getByRole('link', { name: 'old.pcap' })).toBeVisible()
  await page.getByText('Delete analysis').click()
  await page.getByText('Delete permanently').click()
  await expect(page.getByText(/No analyses saved/)).toBeVisible()
})
test('a refused access key is reported', async ({ page }) => {
  await setup(page, 'access')
  await page.goto('/')
  await expect(page.getByLabel('Access key')).toBeFocused()
  await expect(page.getByText('not accepted')).toHaveCount(0)
  await page.getByLabel('Access key').fill('wrong')
  await page.getByText('Continue').click()
  await expect(page.getByText('That access key was not accepted.')).toBeVisible()
})
test('the theme follows the system until one is chosen', async ({ page }) => {
  await setup(page, 'empty')
  await page.emulateMedia({ colorScheme: 'light' })
  await page.goto('/')
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor)
  expect(await background()).toBe('rgb(249, 249, 249)')
  await page.emulateMedia({ colorScheme: 'dark' })
  expect(await background()).toBe('rgb(11, 11, 11)')
  await page.getByRole('button', { name: 'Light mode' }).click()
  expect(await background()).toBe('rgb(249, 249, 249)')
  await page.reload()
  await expect(page.getByRole('button', { name: 'Dark mode' })).toBeVisible()
  expect(await background()).toBe('rgb(249, 249, 249)')
})

test('a file over the limit is refused without sending it', async ({ page }) => {
  await setup(page, 'empty')
  await page.route('**/api/v1/config', (route) =>
    route.fulfill({
      json: { max_upload_bytes: 4, max_packets: 1000, retention_days: 7, llm_enabled: false },
    }),
  )
  let posts = 0
  page.on('request', (r) => (posts += r.method() === 'POST' ? 1 : 0))
  await page.goto('/')
  await expect(page.getByLabel('Choose capture')).toBeEnabled()
  await page.getByLabel('Choose capture').setInputFiles(file)
  await expect(page.getByRole('alert')).toContainText('File too large')
  expect(posts).toBe(0)
})
test('drop a file', async ({ page }) => {
  await setup(page, 'empty')
  await page.goto('/')
  await expect(page.getByLabel('Choose capture')).toBeEnabled()
  const dataTransfer = await page.evaluateHandle(() => {
    const transfer = new DataTransfer()
    transfer.items.add(new File(['synthetic'], 'dropped.pcap'))
    return transfer
  })
  await page.getByLabel('Choose capture').dispatchEvent('drop', { dataTransfer })
  await expect(page.getByRole('heading', { name: 'dropped.pcap' })).toBeVisible()
})
test('the delete token is shown when the browser cannot store it', async ({ page }) => {
  await setup(page, 'empty')
  await page.addInitScript(() =>
    Object.defineProperty(window, 'localStorage', {
      get() {
        throw new DOMException('Blocked', 'SecurityError')
      },
    }),
  )
  await page.goto('/')
  await page.getByText('Network faults').click()
  await expect(page.getByText(job.delete_token)).toBeVisible()
  await page.getByText('Open analysis').click()
  await expect(page).toHaveURL(path)
})
test('a wrong delete token can be corrected', async ({ page }) => {
  await setup(page, 'done')
  await page.goto(path)
  await page.getByText('Delete analysis').click()
  await page.getByLabel('Delete token').fill('d'.repeat(64))
  await page.getByLabel('Delete token').press('Enter')
  await expect(page.getByRole('dialog').getByRole('alert')).toBeVisible()
  await page.getByLabel('Delete token').fill(job.delete_token)
  await page.getByLabel('Delete token').press('Enter')
  await expect(page).toHaveURL('/')
})
test('a delete that failed on the server can be repeated without typing the token', async ({
  page,
}) => {
  await setup(page, 'empty')
  let failures = 1
  await page.route('**/api/v1/analyses/*', (route) =>
    route.request().method() === 'DELETE' && failures-- > 0
      ? route.fulfill({ status: 503, json: {} })
      : route.fallback(),
  )
  await page.goto('/')
  await page.getByLabel('Choose capture').setInputFiles(file)
  await expect(page.getByRole('heading', { name: file.name })).toBeVisible()
  await page.getByText('Delete analysis').click()
  await page.getByText('Delete permanently').click()
  await expect(page.getByRole('dialog').getByRole('alert')).toBeVisible()
  await expect(page.getByLabel('Delete token')).toHaveCount(0)
  await page.getByText('Delete permanently').click()
  await expect(page.getByText(/No analyses saved/)).toBeVisible()
})
test('polling survives a server error', async ({ page }) => {
  await setup(page, 'done')
  let failures = 1
  await page.route('**/api/v1/analyses/*/result', (route) =>
    failures-- > 0 ? route.fulfill({ status: 503, json: {} }) : route.fallback(),
  )
  await page.goto(path)
  await expect(page.getByRole('alert')).toBeVisible()
  await expect(page.getByText('Traffic timeline')).toBeVisible()
  await expect(page.getByRole('alert')).toHaveCount(0)
})
test('filters scope the findings and the markers', async ({ page }) => {
  await setup(page, 'done')
  await page.goto(path)
  const cards = page.locator('details')
  const total = all.findings.length
  await expect(cards).toHaveCount(total)
  await page.getByLabel('Severity').selectOption('high')
  await expect(cards).toHaveCount(all.findings.filter((f) => f.severity === 'high').length)
  await expect(page.locator('.bars .medium')).toHaveCount(0)
  expect(await page.locator('.bars .high').count()).toBeGreaterThan(0)
  await page.getByLabel('Finding type').selectOption('arp_spoofing')
  await expect(page.getByText('No findings match these filters.')).toBeVisible()
  await page.getByText('Clear filters').click()
  await expect(cards).toHaveCount(total)
})
test('every bar of both charts is drawn to scale', async ({ page }) => {
  await setup(page, 'done')
  await page.goto(path)
  const bars = (selector: string) =>
    page.locator(selector).evaluateAll((all) =>
      all.map((bar) => {
        const box = bar.getBoundingClientRect()
        const share = (100 * box.width) / bar.parentElement!.getBoundingClientRect().width
        const color = getComputedStyle(bar).backgroundColor
        return {
          width: box.width,
          height: box.height,
          share,
          painted: !/^rgba\(.*, 0\)$/.test(color),
        }
      }),
    )
  await expect(page.locator('.bucket i').first()).toBeAttached()
  const columns = await bars('.bucket i')
  expect(columns).toHaveLength(all.timeline_buckets.length)
  expect(columns.every((bar) => bar.painted && bar.width >= 1)).toBe(true)
  const packets = all.timeline_buckets.map((bucket) => bucket.packets)
  const tallest = Math.max(...columns.map((bar) => bar.height))
  expect(tallest).toBeGreaterThan(80)
  columns.forEach((bar, i) =>
    expect(Math.abs(bar.height - (tallest * packets[i]) / Math.max(...packets))).toBeLessThan(1),
  )
  const rows = await bars('.protocol i')
  expect(rows).toHaveLength(all.protocols.length)
  expect(rows.every((bar) => bar.painted && bar.height >= 1)).toBe(true)
  const shown = ['L2', 'L3', 'L4', 'L7'].flatMap((layer) =>
    all.protocols.filter((protocol) => protocol.layer === layer),
  )
  rows.forEach((bar, i) =>
    expect(Math.abs(bar.share - shown[i].percent_packets), shown[i].name).toBeLessThan(0.5),
  )
})
test('the reading of the timeline stays and covers nothing', async ({ page }) => {
  await setup(page, 'done')
  await page.goto(path)
  const bars = page.getByRole('slider')
  await bars.hover({ position: { x: 5, y: 60 } })
  const reading = page.locator('.readout')
  await expect(reading).toContainText('packets')
  await page.getByRole('heading', { name: 'Findings' }).hover()
  await expect(reading).toBeVisible()
  await page.getByRole('button', { name: 'bytes', exact: true }).click()
  for (const width of [1280, 360]) {
    await page.setViewportSize({ width, height: 900 })
    const boxes = [page.locator('#help'), reading, bars].map((part) => part.boundingBox())
    const [help, text, plot] = (await Promise.all(boxes)).map((box) => box!)
    expect(text.y).toBeGreaterThanOrEqual(help.y + help.height)
    expect(text.y + text.height).toBeLessThanOrEqual(plot.y)
  }
  await bars.focus()
  await bars.press('Enter')
  await expect(bars).toHaveAttribute('aria-valuetext', /, selected$/)
})
test('a damaged address leads to a way back', async ({ page }) => {
  await setup(page, 'done')
  await page.goto('/analyses/bad')
  await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible()
})
