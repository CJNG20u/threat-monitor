/**
 * Decides whether this screen is a television.
 *
 * Resolution alone cannot tell: a 1080p TV and a 1080p monitor look the same.
 * TV browsers do identify themselves, and Android TV boxes additionally report
 * no touch screen, which no Android phone or tablet does.
 *
 * `?tv=1` forces TV mode and `?tv=0` turns it off (both remembered on that
 * device); `?tv=auto` returns to detection. Use `?tv=1` for a PC driving a TV.
 */
const CHOICE_KEY = 'xlab_tv_mode';
const SKIP_KEY = 'xlab_tv_skip';

const TV_AGENT =
  /smart-?tv|android ?tv|google ?tv|\btv\b|hbbtv|web0s|tizen|netcast|viera|vidaa|bravia|crkey|chromecast|appletv|roku|\bonn\b|mibox|\baft[a-z0-9]+\b/i;

export interface ScreenInfo {
  userAgent: string;
  touchPoints: number;
  width: number;
  height: number;
}

export function looksLikeTv({ userAgent, touchPoints, width, height }: ScreenInfo): boolean {
  if (/\bmobile\b/i.test(userAgent) && !/smart-?tv/i.test(userAgent)) return false;
  if (width < 900 || width <= height) return false;
  if (touchPoints > 0) return false;
  return TV_AGENT.test(userAgent) || /android/i.test(userAgent);
}

export function isTvScreen(): boolean {
  try {
    const param = new URLSearchParams(window.location.search).get('tv');
    if (param === '1' || param === '0') localStorage.setItem(CHOICE_KEY, param);
    if (param === 'auto') localStorage.removeItem(CHOICE_KEY);
    if (param !== null) sessionStorage.removeItem(SKIP_KEY);
    if (sessionStorage.getItem(SKIP_KEY)) return false;
    const choice = localStorage.getItem(CHOICE_KEY);
    if (choice) return choice === '1';
  } catch {
    // Storage can be unavailable; detection still works.
  }
  return looksLikeTv({
    userAgent: navigator.userAgent,
    touchPoints: navigator.maxTouchPoints || 0,
    width: window.innerWidth,
    height: window.innerHeight,
  });
}

/** Shows the full dashboard until the app is closed; the TV view returns next time. */
export function openFullDashboard(): void {
  try {
    sessionStorage.setItem(SKIP_KEY, '1');
  } catch {
    // Without storage the reload simply returns to the TV view.
  }
  window.location.replace('/');
}
