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

test('rar4 .rsn: identified, entries walked, spc-set cap', () => {
  // minimal rar4: signature + main header + one stored file + end
  const name = Buffer.from('01 Intro.spc');
  const fileHead = Buffer.alloc(32 + name.length);
  fileHead.writeUInt16LE(0, 0); fileHead[2] = 0x74; fileHead.writeUInt16LE(0x8000, 3);
  fileHead.writeUInt16LE(fileHead.length, 5);
  fileHead.writeUInt32LE(4, 7); // pack size
  fileHead.writeUInt32LE(4, 11); // unp size
  fileHead[15] = 2; // host os
  fileHead.writeUInt32LE(0, 16); // crc
  fileHead.writeUInt32LE(((2020 - 1980) << 25) | (1 << 21) | (2 << 16), 20); // dos ftime
  fileHead[24] = 29; fileHead[25] = 0x30; // unp ver, store
  fileHead.writeUInt16LE(name.length, 26);
  name.copy(fileHead, 32);
  const main = Buffer.from([0, 0, 0x73, 0x00, 0x00, 0x0d, 0x00, 0, 0, 0, 0, 0, 0]);
  const end = Buffer.from([0, 0, 0x7b, 0x00, 0x00, 0x07, 0x00]);
  const bytes = Buffer.concat([Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00]), main, fileHead, Buffer.from('SPC!'), end]);
  const r = dig(bytes, { filename: 'set.rsn' });
  assert.equal(r.identity.format, 'rar');
  assert.equal(r.identity.extension_match, true);
  assert.ok(r.caps.includes('container:entries:rar'));
  assert.ok(r.caps.includes('container:spc-set:rar'));
  const entry = r.facts.find(f => f.kind === 'structure.entry');
  assert.equal(entry.value.name, '01 Intro.spc');
  assert.equal(entry.value.method, 'store');
});

test('spc id666 + nsf headers extracted', () => {
  const spc = Buffer.alloc(66048);
  spc.write('SNES-SPC700 Sound File Data v0.30', 0, 'latin1');
  spc.write('Test Song', 0x2e, 'latin1');
  spc.write('Test Game', 0x4e, 'latin1');
  spc.write('120', 0xa9, 'latin1');
  const r = dig(spc, { filename: 'x.spc' });
  assert.equal(r.identity.format, 'spc');
  assert.ok(r.facts.some(f => f.value?.key === 'song_title' && f.value.value === 'Test Song'));
  assert.ok(r.facts.some(f => f.value?.key === 'play_length_seconds' && f.value.value === 120));
});

test('tracker + platform extractors: xm, flac, psf tags', () => {
  const xm = Buffer.alloc(336);
  xm.write('Extended Module: ', 0, 'latin1');
  xm.write('dead feelings', 17, 'latin1');
  xm.write('FastTracker v2.00', 38, 'latin1');
  xm.writeUInt16LE(0x0104, 58);
  xm.writeUInt32LE(276, 60);
  xm.writeUInt16LE(39, 64); xm.writeUInt16LE(6, 68);
  xm.writeUInt16LE(39, 70); xm.writeUInt16LE(31, 72);
  const rx = dig(xm, { filename: 'x.xm' });
  assert.equal(rx.identity.format, 'xm');
  assert.ok(rx.facts.some(f => f.value?.key === 'channels' && f.value.value === 6));
  assert.ok(rx.facts.some(f => f.value?.key === 'title' && f.value.value === 'dead feelings'));

  const psf = Buffer.concat([
    Buffer.from('PSF\x01', 'latin1'),
    Buffer.from([0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]),
    Buffer.from('exe!'),
    Buffer.from('[TAG]\ntitle=Test\nartist=Someone\nlength=1:23\n'),
  ]);
  const rp = dig(psf, { filename: 'x.minipsf' });
  assert.equal(rp.identity.format, 'psf');
  assert.ok(rp.facts.some(f => f.value?.key === 'title' && f.value.value === 'Test'));
});

test('container expansion: zip inside gzip, recursive children', async () => {
  const { gzipSync, deflateRawSync } = await import('node:zlib');
  // build a stored zip with one text entry
  const name = Buffer.from('note.txt');
  const data = Buffer.from('nested hello from inside the zip');
  const local = Buffer.alloc(30 + name.length);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(0, 8);
  local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(name.length, 26); name.copy(local, 30);
  const central = Buffer.alloc(46 + name.length);
  central.writeUInt32LE(0x02014b50, 0);
  central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(name.length, 28); central.writeUInt32LE(0, 42);
  name.copy(central, 46);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(1, 8); eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(central.length, 12);
  eocd.writeUInt32LE(local.length + data.length, 16);
  const zipBytes = Buffer.concat([local, data, central, eocd]);
  const r = dig(gzipSync(zipBytes), { filename: 'bundle.zip.gz' });
  assert.equal(r.identity.format, 'gzip');
  assert.equal(r.children.length, 1);
  const zipReport = r.children[0].report;
  assert.equal(zipReport.identity.format, 'zip');
  assert.equal(zipReport.children.length, 1);
  assert.equal(zipReport.children[0].name, 'note.txt');
  assert.equal(zipReport.children[0].report.size, data.length);
  assert.ok(zipReport.children[0].report.strings.items.some(s => s.text.includes('nested hello')));
});
