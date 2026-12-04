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

test('production mode shows an explicit disconnected state and no simulated telemetry', async ({ page }) => {
  await page.addInitScript(() => localStorage.clear());
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'FastAPI Backend Unreachable' })).toBeVisible();
  await expect(page.getByText('Total Incoming Requests')).toHaveCount(0);
  await expect(page.getByRole('img', { name: 'Interactive global cybersecurity threat map' })).toHaveCount(0);
});

test('demonstration mode preserves the dashboard, real map component and fleet UI', async ({ page }) => {
  await enableDemoMode(page);
  await page.goto('/');
  await expect(page.getByText('Total Incoming Requests')).toBeVisible();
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
  await expect(page.getByText('Total Incoming Requests')).toBeVisible();
  await page.getByRole('button', { name: 'Privacy', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Privacy On', exact: true })).toBeVisible();
  await expect(page.getByText('Privacy Mode enabled', { exact: false })).toBeVisible();
  // Demo data contains IPv4 source addresses; privacy mode must mask them.
  await expect(page.getByText(/185\.220\.•••/).first()).toBeVisible();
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
