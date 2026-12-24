// exif extraction: synthetic tiff structures across containers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { dig } from '../src/dig.js';

// little-endian tiff builder: entries are [tag, type, values]
// type 2 ascii, 3 short, 4 long, 5 rational pairs, 7 undefined string
function buildTiff(ifd0, exif = [], gps = [], ifd1 = null) {
  const entrySize = 12;
  const ifdSize = n => 2 + n * entrySize + 4;
  const sections = [
    { entries: ifd0 }, { entries: exif }, { entries: gps },
    { entries: ifd1 ?? [] },
  ];
  // layout: header 8, then ifds in order, then overflow data
  let offset = 8;
  const laid = [];
  for (const s of sections) {
    if (!s.entries.length) { laid.push(null); continue; }
    laid.push({ ...s, at: offset });
    offset += ifdSize(s.entries.length + (s === sections[0] ? (exif.length ? 1 : 0) + (gps.length ? 1 : 0) : 0));
  }
  const dataStart = offset;
  const overflow = [];
  let overflowAt = dataStart;
  const encode = (type, values) => {
    if (type === 2) return Buffer.from(values + '\0', 'latin1');
    if (type === 7) return Buffer.from(values, 'latin1');
    if (type === 3) { const b = Buffer.alloc(values.length * 2); values.forEach((v, i) => b.writeUInt16LE(v, i * 2)); return b; }
    if (type === 4) { const b = Buffer.alloc(values.length * 4); values.forEach((v, i) => b.writeUInt32LE(v, i * 4)); return b; }
    if (type === 5) { const b = Buffer.alloc(values.length * 8); values.forEach(([n, d], i) => { b.writeUInt32LE(n, i * 8); b.writeUInt32LE(d, i * 8 + 4); }); return b; }
    throw new Error('type ' + type);
  };
  const countOf = (type, values, buf) => type === 2 || type === 7 ? buf.length : values.length;
  const writeIfd = (entries, at, nextAt) => {
    const head = Buffer.alloc(2); head.writeUInt16LE(entries.length, 0);
    const parts = [head];
    for (const [tag, type, values] of entries) {
      const e = Buffer.alloc(12);
      e.writeUInt16LE(tag, 0); e.writeUInt16LE(type, 2);
      const buf = encode(type, values);
      e.writeUInt32LE(countOf(type, values, buf), 4);
      if (buf.length <= 4) buf.copy(e, 8);
      else { e.writeUInt32LE(overflowAt, 8); overflow.push(buf); overflowAt += buf.length + (buf.length % 2); if (buf.length % 2) overflow.push(Buffer.alloc(1)); }
      parts.push(e);
    }
    const next = Buffer.alloc(4); next.writeUInt32LE(nextAt, 0);
    parts.push(next);
    return Buffer.concat(parts);
  };
  const [l0, lExif, lGps, l1] = [laid[0], laid[1] ?? null, laid[2] ?? null, laid[3] ?? null];
  const ifd0Entries = [...ifd0];
  if (exif.length) ifd0Entries.push([0x8769, 4, [lExif.at]]);
  if (gps.length) ifd0Entries.push([0x8825, 4, [lGps.at]]);
  const header = Buffer.alloc(8);
  header.write('II', 0, 'latin1'); header.writeUInt16LE(42, 2); header.writeUInt32LE(8, 4);
  const parts = [header, writeIfd(ifd0Entries, l0.at, l1 ? l1.at : 0)];
  if (exif.length) parts.push(writeIfd(exif, lExif.at, 0));
  if (gps.length) parts.push(writeIfd(gps, lGps.at, 0));
  if (ifd1) parts.push(writeIfd(ifd1, l1.at, 0));
  parts.push(...overflow);
  return Buffer.concat(parts);
}

const richTiff = () => buildTiff(
  [[0x010f, 2, 'TestMake'], [0x0110, 2, 'TestModel X100'], [0x0131, 2, 'diglet-test 1.0'],
   [0x0132, 2, '2024:05:06 07:08:09'], [0x0112, 3, [1]]],
  [[0x9003, 2, '2024:05:06 07:08:05'], [0x9011, 2, '-05:00'],
   [0x829a, 5, [[1, 125]]], [0x829d, 5, [[28, 10]]], [0x8827, 3, [200]],
   [0x920a, 5, [[35, 1]]], [0xa434, 2, 'TestLens 35mm'], [0xa002, 4, [6000]], [0xa003, 4, [4000]]],
  [[0x0001, 2, 'N'], [0x0002, 5, [[30, 1], [16, 1], [3000, 100]]],
   [0x0003, 2, 'W'], [0x0004, 5, [[97, 1], [45, 1], [0, 1]]],
   [0x0006, 5, [[150, 1]]], [0x001d, 2, '2024:05:06']],
  [[0x0100, 4, [160]], [0x0101, 4, [120]]],
);

function jpegWith(tiff, extraSegments = []) {
  const seg = (marker, data) => {
    const h = Buffer.alloc(4); h[0] = 0xff; h[1] = marker; h.writeUInt16BE(data.length + 2, 2);
    return Buffer.concat([h, data]);
  };
  const sof = Buffer.from([0xff, 0xc0, 0x00, 0x0b, 0x08, 0x0f, 0xa0, 0x17, 0x70, 0x01, 0x01, 0x11, 0x00]);
  const sos = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x7f, 0xff, 0xd9]);
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    seg(0xe1, Buffer.concat([Buffer.from('Exif\0\0', 'latin1'), tiff])),
    ...extraSegments.map(([m, d]) => seg(m, d)),
    sof, sos,
  ]);
}

test('jpeg exif: camera, exposure, lens, offset time, gps, thumbnail', () => {
  const r = dig(jpegWith(richTiff()), { filename: 'photo.jpg' });
  for (const cap of ['meta:exif:jpeg', 'meta:camera:exif', 'meta:gps:exif', 'meta:timestamp:exif', 'meta:embedded-thumbnail:exif']) {
    assert.ok(r.caps.includes(cap), cap);
  }
  const text = Object.fromEntries(r.facts.filter(f => f.kind === 'meta.text').map(f => [f.value.key, f.value.value]));
  assert.equal(text.make, 'TestMake');
  assert.equal(text.model, 'TestModel X100');
  assert.equal(text.lens_model, 'TestLens 35mm');
  const nums = Object.fromEntries(r.facts.filter(f => f.kind === 'meta.number' && f.value?.key).map(f => [f.value.key, f.value.value]));
  assert.equal(nums.iso_speed, 200);
  assert.equal(nums.f_number, 2.8);
  assert.equal(nums.exposure_time, 0.008);
  assert.equal(nums.focal_length, 35);
  const ts = r.facts.filter(f => f.kind === 'meta.timestamp').map(f => f.value);
  assert.ok(ts.includes('2024-05-06T07:08:05-05:00'), ts.join(','));
  const gps = r.facts.find(f => f.kind === 'meta.gps');
  assert.ok(Math.abs(gps.value.latitude - 30.275) < 1e-6, gps.value.latitude);
  assert.ok(Math.abs(gps.value.longitude - -97.75) < 1e-6, gps.value.longitude);
  assert.equal(gps.value.altitude_m, 150);
  assert.ok(r.patterns.some(p => p.id === 'gps-coordinates-embedded'));
});

test('jpeg xmp + icc segments', () => {
  const xmp = Buffer.from('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:RDF><rdf:Description xmp:CreateDate="2023-01-02T03:04:05Z" xmp:CreatorTool="TestTool"/></rdf:RDF></x:xmpmeta>', 'utf8');
  const iccProfile = Buffer.alloc(132 + 12 + 40);
  iccProfile.write('mntr', 12, 'latin1'); iccProfile.write('RGB ', 16, 'latin1');
  iccProfile.writeUInt32BE(1, 128); iccProfile.write('desc', 132, 'latin1');
  iccProfile.writeUInt32BE(144, 136); iccProfile.writeUInt32BE(40, 140);
  iccProfile.write('desc', 144, 'latin1'); iccProfile.writeUInt32BE(9, 152);
  iccProfile.write('Test P3\0', 156, 'latin1');
  const iccSeg = Buffer.concat([Buffer.from('ICC_PROFILE\0\x01\x01', 'latin1'), iccProfile]);
  const r = dig(jpegWith(richTiff(), [[0xe1, xmp], [0xe2, iccSeg]]), { filename: 'photo.jpg' });
  assert.ok(r.caps.includes('meta:xmp:jpeg'));
  assert.ok(r.caps.includes('meta:icc:jpeg'));
  assert.ok(r.facts.some(f => f.kind === 'meta.icc' && f.value.description === 'Test P3'));
  assert.ok(r.facts.some(f => f.kind === 'meta.timestamp' && f.value === '2023-01-02T03:04:05Z'));
  assert.ok(r.facts.some(f => f.kind === 'meta.text' && f.value.key === 'creator_tool'));
});

test('png eXIf chunk carries the same exif', () => {
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    return Buffer.concat([len, Buffer.from(type, 'latin1'), data, Buffer.alloc(4)]);
  };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(6000, 0); ihdr.writeUInt32BE(4000, 4);
  const bytes = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr), chunk('eXIf', richTiff()), chunk('IEND', Buffer.alloc(0)),
  ]);
  const r = dig(bytes, { filename: 'photo.png' });
  assert.ok(r.caps.includes('meta:exif:png'));
  assert.ok(r.caps.includes('meta:gps:exif'));
});

test('webp: vp8x dimensions + EXIF chunk', () => {
  const chunk = (type, data) => {
    const h = Buffer.alloc(8); h.write(type, 0, 'latin1'); h.writeUInt32LE(data.length, 4);
    return Buffer.concat([h, data, Buffer.alloc(data.length % 2)]);
  };
  const vp8x = Buffer.alloc(10);
  vp8x[0] = 0x18; // exif + alpha flags
  vp8x[4] = 0xff; vp8x[5] = 0x03; // width-1 = 1023
  vp8x[7] = 0xff; vp8x[8] = 0x01; // height-1 = 511
  const body = Buffer.concat([Buffer.from('WEBP', 'latin1'), chunk('VP8X', vp8x), chunk('EXIF', richTiff())]);
  const head = Buffer.alloc(8); head.write('RIFF', 0, 'latin1'); head.writeUInt32LE(body.length, 4);
  const r = dig(Buffer.concat([head, body]), { filename: 'photo.webp' });
  assert.equal(r.identity.format, 'webp');
  const dim = r.facts.find(f => f.kind === 'image.dimensions');
  assert.deepEqual([dim.value.width, dim.value.height], [1024, 512]);
  assert.ok(r.caps.includes('meta:exif:webp'));
  assert.ok(r.caps.includes('meta:camera:exif'));
});

test('tiff: identity + exif + dimensions from ifd0', () => {
  const tiff = buildTiff(
    [[0x0100, 4, [800]], [0x0101, 4, [600]], [0x010f, 2, 'ScanMake']],
    [[0x9003, 2, '2022:02:02 02:02:02']],
  );
  const r = dig(tiff, { filename: 'scan.tif' });
  assert.equal(r.identity.format, 'tiff');
  assert.ok(r.caps.includes('meta:exif:tiff'));
  const dim = r.facts.find(f => f.kind === 'image.dimensions');
  assert.deepEqual([dim.value.width, dim.value.height], [800, 600]);
});

test('hostile exif degrades, report still ships', () => {
  const bad = Buffer.from('II*\0\xff\xff\xff\xffgarbagegarbage', 'latin1');
  const r = dig(jpegWith(bad), { filename: 'photo.jpg' });
  assert.equal(r.identity.format, 'jpeg');
  assert.ok(Array.isArray(r.facts));
});
