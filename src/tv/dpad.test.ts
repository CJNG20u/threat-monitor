import { describe, expect, it } from 'vitest';
import { nextInDirection, type Box } from './dpad';

const box = (left: number, top: number, width = 100, height = 40): Box => ({
  left,
  top,
  right: left + width,
  bottom: top + height,
});

describe('nextInDirection', () => {
  it('moves along a row and stops at its end', () => {
    const row = [box(110, 0), box(220, 0)];
    expect(nextInDirection(box(0, 0), row, 'right')).toBe(0);
    expect(nextInDirection(box(330, 0), row, 'right')).toBe(-1);
  });

  it('steps to the nearest item in a list', () => {
    expect(nextInDirection(box(0, 0), [box(0, 100), box(0, 50)], 'down')).toBe(1);
  });

  it('reaches a list that is not directly below', () => {
    expect(nextInDirection(box(0, 0), [box(800, 100, 300)], 'down')).toBe(0);
  });
});
