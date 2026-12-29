import { test, expect, type Page } from '@playwright/test'

const shot = (page: Page, name: string, fullPage = false) =>
  page.screenshot({ path: 'screenshots/' + name + '.png', fullPage })

test.beforeEach(({ page }) => {
  page.on('console', (message) => {
    if (message.type() === 'error') throw Error('Browser console: ' + message.text())
  })
})

test('a demo from the start page to the explained findings', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByRole('button', { name: 'Everything at once' })).toBeVisible()
  await expect(page.getByText('Up to 50 MB')).toBeVisible()
  await shot(page, 'home')
  await page.getByRole('button', { name: 'Everything at once' }).click()
  await expect(page.getByRole('heading', { name: 'Everything at once' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Traffic timeline' })).toBeVisible()
  await expect(page.getByText('15 of 15')).toBeVisible()
  await shot(page, 'analysis')
  await shot(page, 'analysis-full', true)
  await page.emulateMedia({ colorScheme: 'dark' })
  await shot(page, 'analysis-dark')
  await page.emulateMedia({ colorScheme: 'light' })
  const spoofing = page.locator('details').filter({ hasText: 'Possible ARP spoofing' })
  await spoofing.locator('summary').click()
  await expect(spoofing.getByText('Troubleshooting')).toBeVisible()
  await spoofing.scrollIntoViewIfNeeded()
  await shot(page, 'finding')
  await page.setViewportSize({ width: 390, height: 844 })
  await page.evaluate(() => scrollTo(0, 0))
  await shot(page, 'analysis-phone')
})

test('upload a file, open it from the history, delete it', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByLabel('Choose capture')).toBeEnabled()
  await page.getByLabel('Choose capture').setInputFiles('../demo/pcaps/healthy-office.pcap')
  await expect(page.getByText('Nothing was detected.')).toBeVisible()
  await page.goto('/')
  await page.getByRole('link', { name: 'healthy-office.pcap' }).click()
  await expect(page.getByText('Nothing was detected.')).toBeVisible()
  await page.getByRole('button', { name: 'Delete analysis' }).click()
  await page.getByRole('button', { name: 'Delete permanently' }).click()
  await expect(page.getByText('No analyses saved')).toBeVisible()
})
