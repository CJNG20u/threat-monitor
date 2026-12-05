import { expect, test } from '@playwright/test';

const PREFS_KEY = 'xlab_threat_monitor_prefs_v1';

async function enableDemoMode(page: import('@playwright/test').Page) {
  await page.addInitScript(
    ([key]) => {
      localStorage.setItem(
        key,
        JSON.stringify({
          demoMode: true,
          theme: 'dark',
          privacyMode: false,
          refreshIntervalSec: 15,
        })
      );
    },
    [PREFS_KEY]
  );
}

test('production mode fails closed when authentication is unavailable', async ({ page }) => {
  await page.addInitScript(() => localStorage.clear());
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Authentication required' })).toBeVisible();
  await expect(page.getByText('Observed HTTP Requests')).toHaveCount(0);
  await expect(page.getByRole('img', { name: 'Interactive global cybersecurity threat map' })).toHaveCount(0);
});

test('demonstration mode preserves the dashboard, real map component and fleet UI', async ({ page }) => {
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByText('Observed HTTP Requests')).toBeVisible();
  const map = page.getByRole('img', { name: 'Interactive global cybersecurity threat map' });
  await expect(map).toBeVisible();
  const countryPaths = map.locator('path');
  await expect.poll(async () => countryPaths.count()).toBeGreaterThan(20);
  await expect(page.getByRole('button', { name: 'Zoom in' })).toBeVisible();

  await page.getByRole('button', { name: 'Live Threat Map', exact: true }).click();
  await expect(page.getByText('Live Vector Stream')).toBeVisible();

  await page.getByRole('button', { name: 'Security Events', exact: true }).click();
  await expect(page.getByText('Security Events', { exact: false }).first()).toBeVisible();

  await page.getByRole('button', { name: 'VPS Servers', exact: true }).click();
  await expect(page.getByText('Monitored VPS Infrastructure', { exact: false })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Add VPS Server' })).toBeVisible();
});

test('privacy mode masks source IPs in the visible interface', async ({ page }) => {
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByText('Observed HTTP Requests')).toBeVisible();
  await page.getByRole('button', { name: 'Privacy', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Privacy On', exact: true })).toBeVisible();
  await expect(page.getByText('Privacy Mode enabled', { exact: false })).toBeVisible();
  // Demo data contains IPv4 source addresses; privacy mode must mask them.
  await expect(page.getByText(/185\.220\.•••/).filter({ visible: true }).first()).toBeVisible();
});

test('PWA manifest and installable app shell are served', async ({ page }) => {
  await enableDemoMode(page);
  await page.goto('/');
  const manifestHref = await page.locator('link[rel="manifest"]').getAttribute('href');
  expect(manifestHref).toContain('manifest.webmanifest');
  const manifest = await page.request.get('/manifest.webmanifest');
  expect(manifest.ok()).toBeTruthy();
  const body = await manifest.json();
  expect(body.name).toBe('xLab Threat Monitor');
  expect(body.display).toBe('standalone');
  expect((await page.request.get('/sw.js')).ok()).toBeTruthy();
});

async function assertNoHorizontalScroll(page: import('@playwright/test').Page) {
  await expect
    .poll(async () =>
      page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)
    )
    .toBe(true);
}

const PHONE_WIDTHS = [320, 360, 390, 412, 430];

for (const width of PHONE_WIDTHS) {
  test(`mobile command center has three-column KPIs and no overflow at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    await enableDemoMode(page);
    await page.goto('/');
    await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();
    await assertNoHorizontalScroll(page);

    await expect(page.getByTestId('mobile-header')).toBeVisible();
    await expect(page.getByTestId('mobile-bottom-nav')).toBeVisible();
    await expect(page.getByTestId('security-summary')).toHaveCount(0);

    const kpiGrid = page.getByTestId('mobile-kpi-grid');
    await expect(kpiGrid).toBeVisible();
    const columns = await kpiGrid.evaluate(
      (element) => getComputedStyle(element).gridTemplateColumns.split(' ').filter(Boolean).length
    );
    expect(columns).toBe(3);
    await expect(page.getByTestId('mobile-kpi-card')).toHaveCount(6);

    const firstCard = page.getByTestId('mobile-kpi-card').first();
    const cardBox = await firstCard.boundingBox();
    expect(cardBox?.height || 0).toBeGreaterThanOrEqual(70);
    expect(cardBox?.height || 0).toBeLessThanOrEqual(85);
    await expect(firstCard.locator('.recharts-responsive-container')).toHaveCount(0);

    await expect(page.getByTestId('mobile-summary-strip')).toBeVisible();
    await expect(page.getByTestId('mobile-summary-strip').getByText('Allowed Events')).toBeVisible();
    await expect(page.getByTestId('mobile-summary-strip').getByText('Countries Detected')).toBeVisible();
    await expect(page.getByText('Online VPS Servers').filter({ visible: true })).toHaveCount(0);

    await expect(page.getByLabel('Filter by VPS server').filter({ visible: true })).toHaveCount(0);
    await expect(page.getByLabel('Time range').filter({ visible: true })).toHaveCount(0);

    const mapBox = await page.getByTestId('threat-map').boundingBox();
    expect(mapBox?.height || 0).toBeGreaterThan(250);
    expect((mapBox?.y || 0) + (mapBox?.height || 0)).toBeLessThanOrEqual(844);
  });
}

test('mobile KPI values use the semantic metric palette', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();
  const metrics = [
    'totalRequests',
    'blockedConnections',
    'uniqueSourceIps',
    'failedAuthAttempts',
    'successfulMtlsAuthentications',
    'missingClientCertificates',
  ];
  const colors = await Promise.all(
    metrics.map((metric) =>
      page
        .locator(`[data-metric="${metric}"] [data-testid="mobile-kpi-value"]`)
        .evaluate((element) => getComputedStyle(element).color)
    )
  );
  expect(new Set(colors).size).toBe(6);
  const stripColors = await page
    .getByTestId('mobile-summary-strip')
    .locator('span.font-mono')
    .evaluateAll((elements) => elements.map((element) => getComputedStyle(element).color));
  expect(new Set(stripColors).size).toBe(2);
});

test('mobile drawer exposes global filters and map controls expand', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();

  await page.getByRole('button', { name: 'Open navigation' }).click();
  await expect(page.getByText('Filters', { exact: true })).toBeVisible();
  const serverSelect = page.getByLabel('Filter by VPS server').filter({ visible: true });
  const timeSelect = page.getByLabel('Time range').filter({ visible: true });
  await expect(serverSelect).toBeVisible();
  await expect(timeSelect).toBeVisible();
  await timeSelect.selectOption('7d');
  await expect(timeSelect).toHaveValue('7d');
  await page.getByRole('button', { name: 'Close navigation menu' }).click();

  await expect(page.getByRole('button', { name: 'Show map controls' })).toBeVisible();
  await expect(page.getByTitle('Toggle country volume heatmap')).toBeHidden();
  await page.getByRole('button', { name: 'Show map controls' }).click();
  await expect(page.getByTitle('Toggle country volume heatmap')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Hide map controls' })).toBeVisible();
  await assertNoHorizontalScroll(page);
});

test('mobile event table becomes event cards and server diagnostics expand', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();

  await page.getByTestId('mobile-bottom-nav').getByRole('button', { name: 'Events', exact: true }).click();
  await expect(page.getByText('Live Security Event Feed')).toBeVisible();
  await expect(page.getByTestId('mobile-event-cards')).toBeVisible();
  await expect(page.getByTestId('desktop-event-table')).toBeHidden();
  expect(await page.getByTestId('mobile-event-cards').locator('button').count()).toBeGreaterThan(0);
  await assertNoHorizontalScroll(page);

  await page.getByTestId('mobile-bottom-nav').getByRole('button', { name: 'Servers', exact: true }).click();
  await expect(page.getByText(/Monitored VPS Infrastructure/)).toBeVisible();
  const diagnostics = page.getByTestId('server-diagnostics').first();
  await expect(diagnostics).toBeVisible();
  await diagnostics.locator('summary').click();
  await expect.poll(async () => diagnostics.evaluate((element) => (element as HTMLDetailsElement).open)).toBe(true);
  await assertNoHorizontalScroll(page);
});

test('mobile live map page stays compact without overflow', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();
  await page.getByTestId('mobile-bottom-nav').getByRole('button', { name: 'Map', exact: true }).click();
  await expect(page.getByText('Live Vector Stream')).toBeVisible();
  const mapBox = await page.getByTestId('threat-map').boundingBox();
  expect(mapBox?.height || 0).toBeLessThan(480);
  await assertNoHorizontalScroll(page);
});

test('mobile drawer and settings page remain within the viewport', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();

  await page.getByRole('button', { name: 'Open navigation' }).click();
  await page.getByRole('button', { name: 'Caddy Analytics', exact: true }).click();
  await expect(page.getByText('Caddy Reverse Proxy & mTLS Telemetry')).toBeVisible();
  await assertNoHorizontalScroll(page);

  await page.getByTestId('mobile-bottom-nav').getByRole('button', { name: 'Settings', exact: true }).click();
  await expect(page.getByTestId('page-title')).toHaveText('Settings');
  await assertNoHorizontalScroll(page);
});

test('tablet and desktop retain the approved wide layout', async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 1024 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByText('Observed HTTP Requests')).toBeVisible();
  await expect(page.getByTestId('desktop-sidebar')).toBeVisible();
  await expect(page.getByTestId('mobile-bottom-nav')).toBeHidden();
  await expect(page.getByTestId('mobile-header')).toBeHidden();
  await expect(page.getByTestId('mobile-kpi-grid')).toBeHidden();
  await expect(page.getByTestId('kpi-grid')).toBeVisible();
  await expect(page.getByLabel('Filter by VPS server').filter({ visible: true })).toBeVisible();
  await expect(page.getByLabel('Time range').filter({ visible: true })).toBeVisible();
  await assertNoHorizontalScroll(page);

  await page.setViewportSize({ width: 1024, height: 900 });
  await page.reload();
  await expect(page.getByText('Observed HTTP Requests')).toBeVisible();
  await expect(page.getByTestId('desktop-sidebar')).toBeVisible();
  await assertNoHorizontalScroll(page);

  await page.setViewportSize({ width: 1280, height: 900 });
  await page.reload();
  await expect(page.getByText('Observed HTTP Requests')).toBeVisible();
  const columns = await page
    .getByTestId('kpi-grid')
    .evaluate((element) => getComputedStyle(element).gridTemplateColumns.split(' ').filter(Boolean).length);
  expect(columns).toBe(4);
  const mainPadding = await page.locator('main').evaluate((element) => getComputedStyle(element).paddingLeft);
  expect(mainPadding).toBe('24px');
  const headerHeight = await page.getByTestId('desktop-header').evaluate((element) => element.getBoundingClientRect().height);
  expect(headerHeight).toBeCloseTo(64, 0);
  await expect(page.getByTestId('mobile-bottom-nav')).toBeHidden();
  await assertNoHorizontalScroll(page);
});

test('mobile screenshots for documentation', async ({ page }) => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1 to regenerate screenshots');
  await page.setViewportSize({ width: 390, height: 844 });
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByTestId('mobile-kpi-grid')).toBeVisible();
  await page.screenshot({ path: 'docs/screenshots/mobile-overview.png', fullPage: true });
  await page.getByTestId('mobile-bottom-nav').getByRole('button', { name: 'Events', exact: true }).click();
  await expect(page.getByText('Live Security Event Feed')).toBeVisible();
  await page.screenshot({ path: 'docs/screenshots/mobile-events.png', fullPage: true });
  await page.getByTestId('mobile-bottom-nav').getByRole('button', { name: 'Servers', exact: true }).click();
  await expect(page.getByText(/Monitored VPS Infrastructure/)).toBeVisible();
  await page.screenshot({ path: 'docs/screenshots/mobile-servers.png', fullPage: true });
});
