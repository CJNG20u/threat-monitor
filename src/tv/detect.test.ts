import { describe, expect, it } from 'vitest';
import { looksLikeTv } from './detect';

const chrome = 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
const screen = (userAgent: string, touchPoints = 0, width = 1920, height = 1080) => ({
  userAgent,
  touchPoints,
  width,
  height,
});

describe('looksLikeTv', () => {
  it.each([
    ['Android TV box', screen(`Mozilla/5.0 (Linux; Android 14; onn. 4K Pro Streaming Device) ${chrome}`, 0, 960, 540)],
    ['unnamed Android box', screen(`Mozilla/5.0 (Linux; Android 12; K) ${chrome}`, 0, 1280, 720)],
    ['the xLab TV app', screen(`Mozilla/5.0 (Linux; Android 14; onn. 4K Pro Streaming Device Build/UKQ1) ${chrome.replace('Safari', 'Mobile Safari')}`, 0, 960, 540)],
    ['a TV app that hides the device name', screen(`Mozilla/5.0 (Linux; Android 10; K) ${chrome.replace('Safari', 'Mobile Safari')}`, 0, 960, 540)],
    ['a TV app before its window has a size', screen(`Mozilla/5.0 (Linux; Android 10; K) ${chrome} xLabTV`, 0, 0, 0)],
    ['LG', screen('Mozilla/5.0 (Web0S; Linux/SmartTV) AppleWebKit/537.36 Chrome/108.0.0.0 Safari/537.36')],
    ['Samsung', screen('Mozilla/5.0 (SMART-TV; LINUX; Tizen 7.0) AppleWebKit/537.36 TV Safari/537.36')],
    ['Fire TV', screen(`Mozilla/5.0 (Linux; Android 11; AFTKA) ${chrome}`)],
  ])('detects %s', (_name, info) => {
    expect(looksLikeTv(info)).toBe(true);
  });

  it.each([
    ['a 1080p Linux computer', screen(`Mozilla/5.0 (X11; Linux x86_64) ${chrome}`)],
    ['a 4K Windows computer', screen(`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${chrome}`, 0, 3840, 2160)],
    ['an Android phone on its side', screen(`Mozilla/5.0 (Linux; Android 16; Pixel 9 Pro) ${chrome} Mobile`, 5, 960, 430)],
    ['an Android tablet', screen(`Mozilla/5.0 (Linux; Android 15; Pixel Tablet) ${chrome}`, 5, 1280, 800)],
  ])('leaves %s alone', (_name, info) => {
    expect(looksLikeTv(info)).toBe(false);
  });
});
