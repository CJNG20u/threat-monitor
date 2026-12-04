import { expect, test } from '@playwright/test';

const PREFS_KEY = 'xlab_threat_monitor_prefs_v1';

test.describe('documentation screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1 to regenerate documentation images');

  test('capture the approved dashboard views with labeled demo data', async ({ page }) => {
    await page.addInitScript(
      ([key]) => {
        localStorage.setItem(
          key,
          JSON.stringify({ demoMode: true, theme: 'dark', privacyMode: false })
        );
      },
      [PREFS_KEY]
    );
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.goto('/');
    await expect(page.getByText('Total Incoming Requests')).toBeVisible();
    await page.waitForTimeout(1_000);
    await page.screenshot({ path: 'docs/screenshots/overview.png', fullPage: true });

    await page.getByRole('button', { name: 'Live Threat Map', exact: true }).click();
    await expect(page.getByText('Live Vector Stream')).toBeVisible();
    await page.waitForTimeout(1_000);
    await page.screenshot({ path: 'docs/screenshots/threat-map.png', fullPage: true });

    await page.getByRole('button', { name: 'VPS Servers', exact: true }).click();
    await expect(page.getByText('Monitored VPS Infrastructure', { exact: false })).toBeVisible();
    await page.waitForTimeout(500);
    await page.screenshot({ path: 'docs/screenshots/servers.png', fullPage: true });
  });
});
