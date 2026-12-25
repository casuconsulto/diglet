// identification by magic bytes first; extension is a hint, never the verdict.

export const FORMATS = {
  png:  { mime: 'image/png',        exts: ['png'] },
  jpeg: { mime: 'image/jpeg',       exts: ['jpg', 'jpeg', 'jfif'] },
  wav:  { mime: 'audio/wav',        exts: ['wav', 'wave'] },
  mp3:  { mime: 'audio/mpeg',       exts: ['mp3'] },
  pdf:  { mime: 'application/pdf',  exts: ['pdf'] },
  zip:  { mime: 'application/zip',  exts: ['zip', 'jar', 'docx', 'xlsx', 'pptx', 'odt', 'epub', 'apk'] },
  gif:  { mime: 'image/gif',        exts: ['gif'] },
  webp: { mime: 'image/webp',       exts: ['webp'] },
  tiff: { mime: 'image/tiff',       exts: ['tif', 'tiff'] },
  elf:  { mime: 'application/x-elf', exts: ['elf', 'so', 'o'] },
  pe:   { mime: 'application/vnd.microsoft.portable-executable', exts: ['exe', 'dll'] },
  gzip: { mime: 'application/gzip', exts: ['gz', 'tgz'] },
  rar:  { mime: 'application/vnd.rar', exts: ['rar', 'rsn'] },
  '7z': { mime: 'application/x-7z-compressed', exts: ['7z'] },
  xz:   { mime: 'application/x-xz', exts: ['xz'] },
  zstd: { mime: 'application/zstd', exts: ['zst'] },
  flac: { mime: 'audio/flac', exts: ['flac'] },
  ogg:  { mime: 'audio/ogg', exts: ['ogg', 'oga', 'opus'] },
  midi: { mime: 'audio/midi', exts: ['mid', 'midi'] },
  mp4:  { mime: 'video/mp4', exts: ['mp4', 'm4a', 'm4v', 'mov'] },
  ebml: { mime: 'video/x-matroska', exts: ['mkv', 'webm'] },
  sqlite: { mime: 'application/vnd.sqlite3', exts: ['sqlite', 'db'] },
  wasm: { mime: 'application/wasm', exts: ['wasm'] },
  bmp:  { mime: 'image/bmp', exts: ['bmp'] },
  spc:  { mime: 'audio/x-spc', exts: ['spc'] },
  nsf:  { mime: 'audio/x-nsf', exts: ['nsf', 'nsfe'] },
  gbs:  { mime: 'audio/x-gbs', exts: ['gbs'] },
  sid:  { mime: 'audio/x-sid', exts: ['sid'] },
  vgm:  { mime: 'audio/x-vgm', exts: ['vgm', 'vgz'] },
};

const starts = (b, sig, off = 0) =>
  b.length >= off + sig.length && sig.every((v, i) => b[off + i] === v);
const ascii = (b, s, off = 0) => starts(b, [...s].map(c => c.charCodeAt(0)), off);

// signatures used both for identification (offset 0) and carving (any offset)
export const SIGNATURES = [
  { format: 'png',  sig: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { format: 'jpeg', sig: [0xff, 0xd8, 0xff] },
  { format: 'gif',  sig: [...'GIF8'].map(c => c.charCodeAt(0)) },
  { format: 'pdf',  sig: [...'%PDF-'].map(c => c.charCodeAt(0)) },
  { format: 'zip',  sig: [0x50, 0x4b, 0x03, 0x04] },
  { format: 'gzip', sig: [0x1f, 0x8b] },
  { format: 'elf',  sig: [0x7f, 0x45, 0x4c, 0x46] },
  { format: 'pe',   sig: [0x4d, 0x5a] },
  { format: 'mp3',  sig: [...'ID3'].map(c => c.charCodeAt(0)) },
  { format: 'rar',  sig: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07] },
  { format: '7z',   sig: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
  { format: 'xz',   sig: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] },
  { format: 'zstd', sig: [0x28, 0xb5, 0x2f, 0xfd] },
  { format: 'flac', sig: [...'fLaC'].map(c => c.charCodeAt(0)) },
  { format: 'ogg',  sig: [...'OggS'].map(c => c.charCodeAt(0)) },
  { format: 'midi', sig: [...'MThd'].map(c => c.charCodeAt(0)) },
  { format: 'ebml', sig: [0x1a, 0x45, 0xdf, 0xa3] },
  { format: 'sqlite', sig: [...'SQLite format 3\0'].map(c => c.charCodeAt(0)) },
  { format: 'wasm', sig: [0x00, 0x61, 0x73, 0x6d] },
  { format: 'spc',  sig: [...'SNES-SPC700 Sound File Data'].map(c => c.charCodeAt(0)) },
  { format: 'nsf',  sig: [...'NESM\x1a'].map(c => c.charCodeAt(0)) },
  { format: 'gbs',  sig: [...'GBS\x01'].map(c => c.charCodeAt(0)) },
  { format: 'sid',  sig: [...'PSID'].map(c => c.charCodeAt(0)) },
  { format: 'sid',  sig: [...'RSID'].map(c => c.charCodeAt(0)) },
  { format: 'vgm',  sig: [...'Vgm '].map(c => c.charCodeAt(0)) },
];

export function sniff(bytes) {
  for (const { format, sig } of SIGNATURES) if (starts(bytes, sig)) return format;
  if (ascii(bytes, 'RIFF') && ascii(bytes, 'WAVE', 8)) return 'wav';
  if (ascii(bytes, 'RIFF') && ascii(bytes, 'WEBP', 8)) return 'webp';
  if (starts(bytes, [0x49, 0x49, 0x2a, 0x00]) || starts(bytes, [0x4d, 0x4d, 0x00, 0x2a])) return 'tiff';
  if (ascii(bytes, 'ftyp', 4)) return 'mp4';
  if (ascii(bytes, 'BM') && bytes.length > 14) return 'bmp';
  // mp3 frame sync without id3: 11 sync bits, plausible layer/bitrate fields
  if (bytes.length > 2 && bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0 &&
      (bytes[1] & 0x18) !== 0x08 && (bytes[1] & 0x06) !== 0) return 'mp3';
  // pdf header is allowed within the first 1024 bytes by spec
  const head = Buffer.from(bytes.subarray(0, 1024)).toString('latin1');
  if (head.includes('%PDF-')) return 'pdf';
  return null;
}

export function extensionOf(filename) {
  if (!filename) return null;
  const m = /\.([a-z0-9]+)$/i.exec(filename.trim());
  return m ? m[1].toLowerCase() : null;
}

export function identify(bytes, filename) {
  const format = sniff(bytes);
  const extension = extensionOf(filename);
  const extFormat = extension
    ? Object.keys(FORMATS).find(f => FORMATS[f].exts.includes(extension)) ?? null
    : null;
  return {
    format,                                   // magic verdict, may be null
    mime: format ? FORMATS[format].mime : 'application/octet-stream',
    extension,
    extension_format: extFormat,
    extension_match: format && extFormat ? format === extFormat : null,
  };
}
