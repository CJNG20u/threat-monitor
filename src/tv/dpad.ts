import { useEffect } from 'react';

export type Direction = 'left' | 'right' | 'up' | 'down';
export interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

const KEYS: Record<string, Direction> = {
  ArrowLeft: 'left',
  ArrowRight: 'right',
  ArrowUp: 'up',
  ArrowDown: 'down',
};

/** Index of the closest box in a direction, or -1. Boxes in line with the current one win. */
export function nextInDirection(from: Box, boxes: Box[], dir: Direction): number {
  const horizontal = dir === 'left' || dir === 'right';
  let best = -1;
  let bestScore = Infinity;
  boxes.forEach((box, index) => {
    const ahead =
      dir === 'left' ? from.left - box.right
      : dir === 'right' ? box.left - from.right
      : dir === 'up' ? from.top - box.bottom
      : box.top - from.bottom;
    if (ahead < -2) return;
    const gap = horizontal
      ? Math.max(0, box.top - from.bottom, from.top - box.bottom)
      : Math.max(0, box.left - from.right, from.left - box.right);
    const drift = horizontal
      ? Math.abs((box.top + box.bottom - from.top - from.bottom) / 2)
      : Math.abs(box.left - from.left);
    // Left and right stay in the same band: never jump to a different row.
    if (horizontal && gap > 0 && ahead < gap) return;
    const score = Math.max(0, ahead) + gap * 3 + drift * 0.15;
    if (score < bestScore) {
      bestScore = score;
      best = index;
    }
  });
  return best;
}

/** Arrow keys move focus between buttons; an open dialog keeps focus inside itself. */
export function useDpad(onBack: () => void): void {
  useEffect(() => {
    // Tells the xLab TV app to hand over the remote's arrows instead of moving its pointer.
    document.documentElement.dataset.tvNav = 'dpad';
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape' || event.key === 'GoBack' || event.key === 'BrowserBack') {
        event.preventDefault();
        onBack();
        return;
      }
      const dir = KEYS[event.key];
      if (!dir) return;
      event.preventDefault();
      const scope = document.querySelector('[data-tv-dialog]') ?? document;
      const items = [...scope.querySelectorAll<HTMLElement>('button:not(:disabled)')];
      const current = document.activeElement as HTMLElement | null;
      if (!current || !items.includes(current)) {
        items[0]?.focus();
        return;
      }
      const others = items.filter((el) => el !== current);
      const next = nextInDirection(
        current.getBoundingClientRect(),
        others.map((el) => el.getBoundingClientRect()),
        dir
      );
      if (next < 0) return;
      others[next].focus({ preventScroll: true });
      others[next].scrollIntoView({ block: 'nearest', inline: 'nearest' });
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      delete document.documentElement.dataset.tvNav;
    };
  }, [onBack]);
}
