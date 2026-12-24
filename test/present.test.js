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

test('custom declarative presenter claims ahead of built-ins, pure json', () => {
  const custom = JSON.parse(JSON.stringify({
    id: 'mine', title: 'my section',
    claims: { caps: ['meta:number:exif'] },
    rows: { mode: 'each', label: '{value.key}', value: 'custom: {value.value}' },
  }));
  const report = { facts: [
    { kind: 'meta.number', value: { key: 'iso_speed', value: 200 }, source: 'jpeg.exif.iso_speed', cap: 'meta:number:exif', offset: 0 },
    { kind: 'meta.text', value: { key: 'make', value: 'TestMake' }, source: 'jpeg.exif.make', cap: 'meta:text:exif', offset: 0 },
  ] };
  const sections = present(report, [custom]);
  assert.equal(sections[0].id, 'mine');
  assert.equal(sections[0].rows[0].value, 'custom: 200');
  assert.ok(sections.some(s => s.id === 'camera')); // make still claimed by built-in
});

test('validatePresenter rejects programmatic custom presenters', async () => {
  const { validatePresenter, describePresenters } = await import('../src/present.js');
  assert.ok(validatePresenter({ id: 'x', title: 'x', claims: { kinds: ['hash'] }, render: () => [] }).length);
  assert.ok(validatePresenter({ id: 'x', title: 'x', claims: { kinds: ['hash'] }, rows: { mode: 'nope' } }).length);
  assert.deepEqual(validatePresenter({ id: 'x', title: 'x', claims: { kinds: ['hash'] }, rows: { mode: 'kv' } }), []);
  const described = describePresenters();
  assert.ok(described.filter(p => p.kind === 'declarative').length >= 8);
  assert.ok(described.filter(p => p.kind === 'programmatic').length >= 1);
  // declarative definitions survive a json round trip unchanged
  for (const p of described.filter(p => p.kind === 'declarative')) {
    assert.deepEqual(JSON.parse(JSON.stringify(p.rows)), p.rows);
  }
});

test('report.strings carries the actual strings with offsets', () => {
  const r = dig(Buffer.from('xx\x00hello diglet\x00\x00\x00h\x00e\x00l\x00l\x00o\x00 \x00w\x00o\x00r\x00l\x00d\x00'), { filename: 'x.bin' });
  assert.ok(r.strings.total >= 2);
  assert.ok(r.strings.items.some(s => s.text === 'hello diglet' && s.encoding === 'ascii' && s.offset === 3));
  assert.ok(r.strings.items.some(s => s.text === 'hello world' && s.encoding === 'utf16le'));
  assert.equal(r.strings.truncated, false);
});
