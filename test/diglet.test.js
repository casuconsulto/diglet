import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync } from 'node:zlib';
import { dig } from '../src/dig.js';
import { runDig } from '../src/run.js';

// --- fixture builders (synthetic, no binary blobs in the repo) ---

function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  return Buffer.concat([len, Buffer.from(type, 'latin1'), data, Buffer.alloc(4)]); // crc ignored by diglet
}
function pngFixture({ text = null, time = null, trailing = Buffer.alloc(0) } = {}) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(3, 0); ihdr.writeUInt32BE(2, 4); ihdr[8] = 8; ihdr[9] = 2;
  const parts = [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr)];
  if (text) parts.push(chunk('tEXt', Buffer.from(`Creation Time\0${text}`, 'latin1')));
  if (time) {
    const t = Buffer.alloc(7);
    t.writeUInt16BE(time[0], 0); t[2] = time[1]; t[3] = time[2]; t[4] = time[3]; t[5] = time[4]; t[6] = time[5];
    parts.push(chunk('tIME', t));
  }
  parts.push(chunk('IEND', Buffer.alloc(0)), trailing);
  return Buffer.concat(parts);
}
function jpegFixture() {
  // minimal jpeg: SOI, APP1 exif (little-endian tiff, one datetime), SOF0, SOS, EOI
  const tiff = Buffer.alloc(8 + 2 + 12 + 4 + 20);
  tiff.write('II', 0, 'latin1'); tiff.writeUInt16LE(42, 2); tiff.writeUInt32LE(8, 4);
  tiff.writeUInt16LE(1, 8);
  tiff.writeUInt16LE(0x0132, 10); tiff.writeUInt16LE(2, 12); tiff.writeUInt32LE(20, 14);
  tiff.writeUInt32LE(8 + 2 + 12 + 4, 18);
  tiff.write('2020:01:02 03:04:05\0', 26, 'latin1');
  const app1data = Buffer.concat([Buffer.from('Exif\0\0', 'latin1'), tiff]);
  const app1 = Buffer.alloc(4); app1[0] = 0xff; app1[1] = 0xe1; app1.writeUInt16BE(app1data.length + 2, 2);
  const sof = Buffer.from([0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x10, 0x00, 0x20, 0x01, 0x01, 0x11, 0x00]);
  const sos = Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x7f, 0xff, 0xd9]);
  return Buffer.concat([Buffer.from([0xff, 0xd8]), app1, app1data, sof, sos]);
}
function wavFixture() {
  const fmt = Buffer.alloc(16);
  fmt.writeUInt16LE(1, 0); fmt.writeUInt16LE(2, 2); fmt.writeUInt32LE(44100, 4); fmt.writeUInt16LE(16, 14);
  const infoBody = Buffer.concat([Buffer.from('INFO', 'latin1'),
    (() => { const v = Buffer.from('2021-06-01\0', 'latin1'); const h = Buffer.alloc(8); h.write('ICRD', 0, 'latin1'); h.writeUInt32LE(v.length, 4); return Buffer.concat([h, v, Buffer.alloc(v.length % 2)]); })()]);
  const riffChunk = (type, data) => {
    const h = Buffer.alloc(8); h.write(type, 0, 'latin1'); h.writeUInt32LE(data.length, 4);
    return Buffer.concat([h, data, Buffer.alloc(data.length % 2)]);
  };
  const body = Buffer.concat([Buffer.from('WAVE', 'latin1'), riffChunk('fmt ', fmt), riffChunk('LIST', infoBody), riffChunk('data', Buffer.alloc(8))]);
  const head = Buffer.alloc(8); head.write('RIFF', 0, 'latin1'); head.writeUInt32LE(body.length, 4);
  return Buffer.concat([head, body]);
}
function mp3Fixture() {
  const frame = (id, val) => {
    const data = Buffer.concat([Buffer.from([3]), Buffer.from(val, 'utf8')]);
    const h = Buffer.alloc(10); h.write(id, 0, 'latin1'); h.writeUInt32BE(data.length, 4);
    return Buffer.concat([h, data]);
  };
  const frames = Buffer.concat([frame('TIT2', 'test song'), frame('TDRC', '2019-03-04')]);
  const head = Buffer.alloc(10); head.write('ID3', 0, 'latin1'); head[3] = 3;
  head[6] = (frames.length >> 21) & 0x7f; head[7] = (frames.length >> 14) & 0x7f;
  head[8] = (frames.length >> 7) & 0x7f; head[9] = frames.length & 0x7f;
  return Buffer.concat([head, frames, Buffer.from([0xff, 0xfb, 0x90, 0x00])]);
}
function zipFixture() {
  const name = Buffer.from('hello.txt', 'utf8');
  const data = Buffer.from('hello diglet', 'utf8');
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(0, 8); // stored
  local.writeUInt16LE(0x5800, 10); local.writeUInt16LE(0x5521, 12); // 2022-09-01-ish dos time
  local.writeUInt32LE(data.length, 18); local.writeUInt32LE(data.length, 22);
  local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(0, 10);
  central.writeUInt16LE(0x5800, 12); central.writeUInt16LE(0x5521, 14);
  central.writeUInt32LE(data.length, 20); central.writeUInt32LE(data.length, 24);
  central.writeUInt16LE(name.length, 28);
  const cd = Buffer.concat([central, name]);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(1, 8); eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(local.length + name.length + data.length, 16);
  return Buffer.concat([local, name, data, cd, eocd]);
}
const pdfFixture = () => Buffer.from(
  '%PDF-1.7\n1 0 obj<</Title (hello)/Author (oz)/CreationDate (D:20180102030405)/ModDate (D:20240102030405)>>endobj\n' +
  'trailer<</Root 1 0 R>>\n%%EOF\n', 'latin1');

// --- tests ---

test('png: identity, dimensions, text + time caps, timestamp disagreement', () => {
  const r = dig(pngFixture({ text: '2019-01-01T00:00:00Z', time: [2024, 6, 1, 12, 0, 0] }), { filename: 'a.png' });
  assert.equal(r.identity.format, 'png');
  assert.equal(r.identity.extension_match, true);
  assert.ok(r.caps.includes('image:dimensions:png'));
  assert.ok(r.caps.includes('meta:timestamp:png-time'));
  assert.ok(r.caps.includes('meta:timestamp:png-text'));
  assert.ok(r.patterns.some(p => p.id === 'timestamp-disagreement'));
});

test('png named .jpg: extension mismatch is a finding, magic wins', () => {
  const r = dig(pngFixture(), { filename: 'photo.jpg' });
  assert.equal(r.identity.format, 'png');
  assert.ok(r.patterns.some(p => p.id === 'extension-mismatch' && p.severity === 'high'));
});

test('png trailing data after IEND, incl. embedded zip carve', () => {
  const r = dig(pngFixture({ trailing: zipFixture() }), { filename: 'a.png' });
  assert.ok(r.patterns.some(p => p.id === 'trailing-data'));
  assert.ok(r.patterns.some(p => p.id === 'embedded-files'));
  assert.ok(r.caps.includes('bytes:embedded-signatures:generic'));
});

test('caps come from observation: bare png advertises no text cap', () => {
  const r = dig(pngFixture(), { filename: 'a.png' });
  assert.ok(!r.caps.some(c => c.startsWith('meta:')));
  assert.ok(r.patterns.some(p => p.id === 'metadata-absent'));
});

test('jpeg exif datetime + dimensions', () => {
  const r = dig(jpegFixture(), { filename: 'a.jpg' });
  assert.equal(r.identity.format, 'jpeg');
  assert.ok(r.caps.includes('meta:timestamp:exif'));
  const dim = r.facts.find(f => f.kind === 'image.dimensions');
  assert.deepEqual([dim.value.width, dim.value.height], [32, 16]);
  assert.ok(r.facts.some(f => f.kind === 'meta.timestamp' && f.value.startsWith('2020-01-02')));
});

test('wav fmt + INFO creation date', () => {
  const r = dig(wavFixture(), { filename: 'a.wav' });
  assert.equal(r.identity.format, 'wav');
  const fmt = r.facts.find(f => f.kind === 'audio.format');
  assert.equal(fmt.value.sample_rate, 44100);
  assert.ok(r.caps.includes('meta:timestamp:wav-info'));
});

test('mp3 id3 title + recording date', () => {
  const r = dig(mp3Fixture(), { filename: 'a.mp3' });
  assert.equal(r.identity.format, 'mp3');
  assert.ok(r.facts.some(f => f.kind === 'meta.text' && f.value.value === 'test song'));
  assert.ok(r.caps.includes('meta:timestamp:id3'));
});

test('zip central directory entries + entry timestamps', () => {
  const r = dig(zipFixture(), { filename: 'a.zip' });
  assert.equal(r.identity.format, 'zip');
  const entry = r.facts.find(f => f.kind === 'structure.entry');
  assert.equal(entry.value.name, 'hello.txt');
  assert.ok(r.caps.includes('meta:timestamp:zip-entry'));
});

test('pdf info dict + date disagreement, no trailing-data false positive', () => {
  const r = dig(pdfFixture(), { filename: 'a.pdf' });
  assert.equal(r.identity.format, 'pdf');
  assert.ok(r.caps.includes('meta:timestamp:pdf-info'));
  assert.ok(r.patterns.some(p => p.id === 'timestamp-disagreement'));
  assert.ok(!r.patterns.some(p => p.id === 'trailing-data'));
});

test('generic fallback: unknown bytes get hashes, entropy, interesting strings', () => {
  const r = dig(Buffer.from('see https://example.com/x and api_key=abc123secret'), { filename: 'mystery.bin' });
  assert.equal(r.identity.format, null);
  assert.ok(r.facts.some(f => f.kind === 'hash'));
  assert.ok(r.facts.some(f => f.kind === 'string.url'));
  assert.ok(r.patterns.some(p => p.id === 'interesting-strings' && p.severity === 'high'));
});

test('hostile truncation degrades to findings, not a throw', () => {
  const r = dig(pngFixture().subarray(0, 20), { filename: 'a.png' });
  assert.equal(r.identity.format, 'png');
  assert.ok(r.patterns.some(p => p.id === 'truncated'));
});

test('worker-sandboxed run returns the same report shape', async () => {
  const r = await runDig(pngFixture(), { filename: 'a.png' });
  assert.equal(r.identity.format, 'png');
  assert.ok(Array.isArray(r.caps) && Array.isArray(r.facts) && Array.isArray(r.patterns));
});

test('ztxt compressed text chunk inflates', () => {
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(1, 0); ihdr.writeUInt32BE(1, 4);
  const ztxt = chunk('zTXt', Buffer.concat([Buffer.from('Comment\0', 'latin1'), Buffer.from([0]), deflateSync('compressed hello')]));
  const bytes = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), ztxt, chunk('IEND', Buffer.alloc(0))]);
  const r = dig(bytes, { filename: 'a.png' });
  assert.ok(r.facts.some(f => f.kind === 'meta.text' && f.value.value === 'compressed hello'));
});
