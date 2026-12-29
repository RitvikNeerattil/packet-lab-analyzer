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
const reports = { done: all, clean, hostile, truncated, extreme }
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
        max_upload_bytes: 50000000,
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
  await expect(page.getByText('All times')).toBeVisible()
  await page.getByRole('button', { name: /^bytes$/i }).click()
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
  await expect(page.getByText('old.pcap')).toBeVisible()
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
