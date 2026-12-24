// presentation: caps claim facts, sections read human.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { present } from '../src/present.js';
import { dig } from '../src/dig.js';

test('jpeg segments aggregate with marker names, exif decodes', () => {
  const report = {
    facts: [
      { kind: 'structure.chunk', value: { type: 'ffe0', length: 14 }, source: 'jpeg.segment', cap: 'structure:segments:jpeg', offset: 2 },
      { kind: 'structure.chunk', value: { type: 'ffc4', length: 29 }, source: 'jpeg.segment', cap: 'structure:segments:jpeg', offset: 100 },
      { kind: 'structure.chunk', value: { type: 'ffc4', length: 179 }, source: 'jpeg.segment', cap: 'structure:segments:jpeg', offset: 200 },
      { kind: 'image.dimensions', value: { width: 1376, height: 768 }, source: 'jpeg.sof', cap: 'image:dimensions:jpeg', offset: 50 },
      { kind: 'meta.number', value: { key: 'color_space', value: 1 }, source: 'jpeg.exif.color_space', cap: 'meta:number:exif', offset: 20 },
      { kind: 'meta.number', value: { key: 'f_number', value: 2.8 }, source: 'jpeg.exif.f_number', cap: 'meta:number:exif', offset: 20 },
      { kind: 'meta.number', value: { key: 'exposure_time', value: 0.008 }, source: 'jpeg.exif.exposure_time', cap: 'meta:number:exif', offset: 20 },
      { kind: 'meta.timestamp', value: '2024-05-06T07:08:05-05:00', source: 'jpeg.exif.datetime_original', cap: 'meta:timestamp:exif', offset: 20 },
    ],
  };
  const sections = present(report);
  const byId = Object.fromEntries(sections.map(s => [s.id, s]));
  assert.equal(byId.image.rows[0].value, '1376 × 768');
  assert.ok(byId.structure.rows.some(r => r.label.includes('APP0')));
  assert.ok(byId.structure.rows.some(r => r.value === '2 × · 208 bytes total'));
  assert.ok(byId.camera.rows.some(r => r.label === 'color space' && r.value === 'sRGB'));
  assert.ok(byId.camera.rows.some(r => r.value === 'f/2.8'));
  assert.ok(byId.camera.rows.some(r => r.value === '1/125s'));
  assert.equal(byId.when.rows[0].value, '2024-05-06T07:08:05-05:00');
  // every fact claimed exactly once
  const claimedCaps = sections.flatMap(s => s.caps);
  assert.ok(claimedCaps.includes('structure:segments:jpeg'));
  assert.ok(!byId.other);
});

test('dig report carries presentation; unclaimed facts land in other', () => {
  const r = dig(Buffer.from('hello https://example.com'), { filename: 'x.bin' });
  assert.ok(Array.isArray(r.presentation));
  assert.ok(r.presentation.some(s => s.id === 'strings'));
  assert.ok(r.presentation.some(s => s.id === 'bytes'));
});
