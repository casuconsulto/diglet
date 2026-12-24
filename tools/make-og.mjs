// generates public/og.png (1200x630) deterministically, pure node:
// dark field, halftone dots dissolving right, scanlines, pixel "diglet".
// shape carries the identity (dots + letterforms), not color alone.
import { deflateSync } from 'node:zlib';
import { writeFileSync } from 'node:fs';

const W = 1200, H = 630;
const px = new Uint8Array(W * H * 3);
const set = (x, y, r, g, b) => {
  if (x < 0 || y < 0 || x >= W || y >= H) return;
  const i = (y * W + x) * 3;
  px[i] = r; px[i + 1] = g; px[i + 2] = b;
};
const rect = (x0, y0, w, h, c) => {
  for (let y = y0; y < y0 + h; y++) for (let x = x0; x < x0 + w; x++) set(x, y, ...c);
};

// background: near-black with a faint vertical falloff
for (let y = 0; y < H; y++) {
  const v = 14 + Math.round(10 * (1 - y / H));
  rect(0, y, W, 1, [v, v + 2, v]);
}
// halftone dots, radius shrinking left -> right (dissolving into noise)
for (let gy = 24; gy < H; gy += 36) {
  for (let gx = 24; gx < W; gx += 36) {
    const t = gx / W;
    const r = Math.max(0, 13 * (1 - t) - ((gx * 7 + gy * 13) % 5));
    if (r < 1) continue;
    const green = 90 + Math.round(120 * (1 - t));
    for (let y = -r; y <= r; y++) for (let x = -r; x <= r; x++) {
      if (x * x + y * y <= r * r) set(gx + x, gy + y, 20, green, 60);
    }
  }
}
// 5x7 pixel glyphs
const GLYPH = {
  d: ['....#', '....#', '.####', '#...#', '#...#', '#...#', '.####'],
  i: ['..#..', '.....', '.##..', '..#..', '..#..', '..#..', '.###.'],
  g: ['.####', '#...#', '#...#', '.####', '....#', '#...#', '.###.'],
  l: ['.##..', '..#..', '..#..', '..#..', '..#..', '..#..', '.###.'],
  e: ['.###.', '#...#', '#....', '####.', '#....', '#...#', '.###.'],
  t: ['..#..', '..#..', '.###.', '..#..', '..#..', '..#..', '...##'],
};
const word = 'diglet', S = 26, gap = S;
const wordW = word.length * (5 * S + gap) - gap;
const x0 = Math.round((W - wordW) / 2), y0 = 200;
// offset shadow pass (glitch split), then main pass
for (const [dx, dy, c] of [[10, 6, [30, 90, 110]], [0, 0, [57, 255, 136]]]) {
  [...word].forEach((ch, n) => {
    GLYPH[ch].forEach((row, ry) => [...row].forEach((cell, rx) => {
      if (cell === '#') rect(x0 + dx + n * (5 * S + gap) + rx * S, y0 + dy + ry * S, S - 3, S - 3, c);
    }));
  });
}
// dig marks: three chevrons under the word
for (let n = 0; n < 3; n++) {
  const cx = W / 2 - 90 + n * 90, cy = 470;
  for (let k = 0; k < 34; k++) {
    rect(cx - k, cy + k, 12, 12, [230, 230, 230]);
    rect(cx + k, cy + k, 12, 12, [230, 230, 230]);
  }
}
// scanlines
for (let y = 0; y < H; y += 4) rect(0, y, W, 1, [8, 10, 8]);

// png encode
const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = buf => {
  let c = 0xffffffff;
  for (const v of buf) c = crcTable[(c ^ v) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const chunk = (type, data) => {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
};
const ihdr = Buffer.alloc(13);
ihdr.writeUInt32BE(W, 0); ihdr.writeUInt32BE(H, 4);
ihdr[8] = 8; ihdr[9] = 2; // 8-bit rgb
const raw = Buffer.alloc(H * (1 + W * 3));
for (let y = 0; y < H; y++) {
  raw[y * (1 + W * 3)] = 0;
  raw.set(px.subarray(y * W * 3, (y + 1) * W * 3), y * (1 + W * 3) + 1);
}
const png = Buffer.concat([
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  chunk('IHDR', ihdr),
  chunk('tEXt', Buffer.from('Title\0diglet - an applet that digs', 'latin1')),
  chunk('IDAT', deflateSync(raw, { level: 9 })),
  chunk('IEND', Buffer.alloc(0)),
]);
const out = new URL('../public/og.png', import.meta.url);
writeFileSync(out, png);
console.log(`og.png ${W}x${H} ${png.length} bytes`);
