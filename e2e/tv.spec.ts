import { expect, test } from '@playwright/test';

const demo = async (page: import('@playwright/test').Page) => {
  await page.addInitScript(() =>
    localStorage.setItem('xlab_threat_monitor_prefs_v1', JSON.stringify({ demoMode: true, theme: 'dark' }))
  );
};

test.describe('television', () => {
  test.use({
    viewport: { width: 1280, height: 720 },
    userAgent:
      'Mozilla/5.0 (Linux; Android 14; onn. 4K Pro Streaming Device) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36',
  });

  test('is detected and works with only the arrow, OK and Back keys', async ({ page }) => {
    await demo(page);
    await page.goto('/');
    await expect(page.getByRole('button', { name: 'Overview' })).toBeFocused();
    await expect(page.locator('.tv-feed .tv-row').first()).toBeVisible();

    await page.keyboard.press('ArrowDown');
    await expect(page.locator('.tv-feed .tv-row').first()).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('dialog')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Close' })).toBeFocused();
    await page.evaluate(() => window.history.back());
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.locator('.tv-feed .tv-row').first()).toBeFocused();

    await page.keyboard.press('ArrowUp');
    for (let i = 0; i < 6; i++) await page.keyboard.press('ArrowLeft');
    for (const name of ['Sources', 'Sign-ins', 'Web', 'Servers']) {
      await page.keyboard.press('ArrowRight');
      await page.keyboard.press('Enter');
      await expect(page.getByRole('button', { name, exact: true })).toHaveAttribute('aria-current', 'page');
      await expect(page.locator('.tv-panel').first()).toBeVisible();
      const overflow = await page.evaluate(() =>
        [...document.querySelectorAll('.tv-panel, .tv-row, .tv-top')].filter(
          (el) => el.scrollHeight > el.clientHeight + 2 || el.scrollWidth > el.clientWidth + 2
        ).length
      );
      expect(overflow).toBe(0);
    }
    await page.keyboard.press('Escape');
    await expect(page.getByRole('button', { name: 'Overview' })).toHaveAttribute('aria-current', 'page');
  });
});

test('a computer with a TV-sized screen keeps the normal dashboard', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await demo(page);
  await page.goto('/');
  await expect(page.getByTestId('desktop-sidebar')).toBeVisible();
  await expect(page.locator('.tv')).toHaveCount(0);
});

test('?tv=1 turns the TV dashboard on and is remembered', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await demo(page);
  await page.goto('/?tv=1');
  await expect(page.locator('.tv')).toBeVisible();
  await page.goto('/');
  await expect(page.locator('.tv')).toBeVisible();
  await page.goto('/?tv=0');
  await expect(page.getByTestId('desktop-sidebar')).toBeVisible();
});
