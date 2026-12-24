// fixture expectations for IMG_5029 copy B; see test/fixtures/img-5029.md.
// the 2.4mb image is not committed: tests skip when the vm copy is absent.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { dig } from '../src/dig.js';

const COPY_B = `${homedir()}/workspace/user/media_library/image/image-a2ca440b.png`;
const present = existsSync(COPY_B);
const report = present ? dig(readFileSync(COPY_B), { filename: 'IMG_5029.png' }) : null;
const skip = present ? false : 'copy B not on this machine (see test/fixtures/img-5029.md)';

test('img-5029 copy B: png by magic, extension agrees, 1128x1373', { skip }, () => {
  assert.equal(report.identity.format, 'png');
  assert.equal(report.identity.extension_match, true);
  assert.equal(report.size, 2428476);
  const dim = report.facts.find(f => f.kind === 'image.dimensions');
  assert.deepEqual([dim.value.width, dim.value.height], [1128, 1373]);
  assert.ok(report.facts.some(f => f.kind === 'hash' &&
    f.value === 'a2ca440bdc47161fc8c960a5a05547ae177f69bb92293bd55f043f3aa24e0d26'));
});

test('img-5029 copy B: exact chunk inventory, no trailing/mismatch', { skip }, () => {
  const chunks = report.facts.filter(f => f.kind === 'structure.chunk').map(f => f.value);
  const byType = {};
  for (const c of chunks) (byType[c.type] ??= []).push(c.length);
  assert.deepEqual(byType.IHDR, [13]);
  assert.deepEqual(byType.iCCP, [294]);
  assert.deepEqual(byType.IEND, [0]);
  assert.equal(byType.IDAT.length, 593);
  assert.equal(byType.IDAT.reduce((a, b) => a + b, 0), 2421009);
  assert.equal(Math.max(...byType.IDAT), 4096);
  const ids = report.patterns.map(p => p.id);
  assert.ok(!ids.includes('trailing-data'));
  assert.ok(!ids.includes('extension-mismatch'));
  assert.ok(!ids.includes('truncated'));
});

test('img-5029: meta:icc cap from iCCP (profile name, Display P3)', { skip }, () => {
  assert.ok(report.caps.includes('meta:icc:png'));
  const icc = report.facts.find(f => f.kind === 'meta.icc');
  assert.equal(icc.value.profile_name, '_');
  assert.match(icc.value.description, /Display P3/);
  assert.equal(icc.value.size, 520);
  // icc is the only metadata: no exif/xmp/c2pa caps advertised
  assert.ok(!report.caps.some(c => c.startsWith('meta:exif') || c.startsWith('meta:xmp') || c.startsWith('provenance:')));
});

test('img-5029: per-cap absence findings (exif/xmp/c2pa), not silence', { todo: 'only generic metadata-absent today' }, () => {
  const ids = report.patterns.map(p => p.id);
  assert.ok(ids.includes('metadata-absent:exif'));
  assert.ok(ids.includes('metadata-absent:c2pa'));
});

test('img-5029: chunk crc validation reported', { todo: 'crcs not validated yet' }, () => {
  assert.ok(report.caps.includes('structure:crc-valid:png'));
});

test('img-5029: encoder fingerprint from IDAT chunking + icc profile name', { todo: 'no fingerprint pattern yet' }, () => {
  assert.ok(report.patterns.some(p => p.id === 'encoder-fingerprint'));
});
