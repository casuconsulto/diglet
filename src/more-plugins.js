// second wave of extractors: tracker modules, more chiptune,
// and the platforms identification already knew but couldn't read.
// same contract as plugins.js: { caps, facts, logicalEnd?, truncated? }

import { gunzipSync } from 'node:zlib';

const fact = (kind, value, source, cap, offset) =>
  ({ kind, value, source, cap, ...(offset !== undefined ? { offset } : {}) });
const latin1 = (b, a, z) => Buffer.from(b.subarray(a, Math.min(z, b.length))).toString('latin1');
const utf8 = (b, a, z) => Buffer.from(b.subarray(a, Math.min(z, b.length))).toString('utf8');
const u16le = (b, o) => b[o] | (b[o + 1] << 8);
const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u16be = (b, o) => (b[o] << 8) | b[o + 1];
const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const trimField = (b, a, z) => latin1(b, a, z).replace(/\0.*$/s, '').trim();
const printable = s => /^[\x20-\x7e]+$/.test(s);

function textFact(caps, facts, key, value, source, cap, offset) {
  if (value && printable(value)) {
    caps.add(cap);
    facts.push(fact('meta.text', { key, value }, source, cap, offset));
  }
}
function numFact(caps, facts, key, value, source, cap, offset) {
  caps.add(cap);
  facts.push(fact('meta.number', { key, value }, source, cap, offset));
}

// ---------- tracker modules ----------

const MOD_CHANNELS = { 'M.K.': 4, 'M!K!': 4, 'FLT4': 4, 'FLT8': 8, '4CHN': 4, '6CHN': 6, '8CHN': 8, 'CD81': 8, 'OKTA': 8, 'OCTA': 8, '16CN': 16, '32CN': 32 };

export const mod = {
  id: 'mod', formats: ['mod'],
  extract(bytes) {
    const caps = new Set(['audio:module:mod']), facts = [];
    textFact(caps, facts, 'title', trimField(bytes, 0, 20), 'mod.header.title', 'meta:text:mod', 0);
    const sig = latin1(bytes, 1080, 1084);
    const channels = MOD_CHANNELS[sig] ?? (parseInt(sig, 10) || 4);
    numFact(caps, facts, 'channels', channels, 'mod.signature', 'audio:module:mod', 1080);
    numFact(caps, facts, 'song_length_orders', bytes[950], 'mod.header.song-length', 'audio:module:mod', 950);
    let patterns = 0;
    for (let i = 0; i < 128; i++) patterns = Math.max(patterns, bytes[952 + i] + 1);
    numFact(caps, facts, 'patterns', patterns, 'mod.pattern-table', 'audio:module:mod', 952);
    // sample names are where mod authors hid the liner notes
    const names = [];
    for (let i = 0; i < 31; i++) {
      const name = trimField(bytes, 20 + i * 30, 20 + i * 30 + 22);
      const len = u16be(bytes, 20 + i * 30 + 22) * 2;
      if (name) names.push(name);
      if (len > 0) {
        facts.push(fact('structure.entry', { name: name || `sample ${i + 1}`, size: len }, 'mod.sample-header', 'audio:samples:mod', 20 + i * 30));
      }
    }
    if (names.length) {
      caps.add('audio:samples:mod');
      textFact(caps, facts, 'sample_names', names.join(' | ').slice(0, 500), 'mod.sample-headers', 'meta:text:mod', 20);
    }
    return { caps: [...caps], facts };
  },
};

export const xm = {
  id: 'xm', formats: ['xm'],
  extract(bytes) {
    const caps = new Set(['audio:module:xm']), facts = [];
    textFact(caps, facts, 'title', trimField(bytes, 17, 37), 'xm.header.title', 'meta:text:xm', 17);
    textFact(caps, facts, 'tracker', trimField(bytes, 38, 58), 'xm.header.tracker', 'meta:text:xm', 38);
    const ver = u16le(bytes, 58);
    textFact(caps, facts, 'format_version', `${ver >> 8}.${String(ver & 0xff).padStart(2, '0')}`, 'xm.header.version', 'audio:module:xm', 58);
    const h = 60;
    numFact(caps, facts, 'song_length_orders', u16le(bytes, h + 4), 'xm.header.song-length', 'audio:module:xm', h + 4);
    numFact(caps, facts, 'channels', u16le(bytes, h + 8), 'xm.header.channels', 'audio:module:xm', h + 8);
    numFact(caps, facts, 'patterns', u16le(bytes, h + 10), 'xm.header.patterns', 'audio:module:xm', h + 10);
    numFact(caps, facts, 'instruments', u16le(bytes, h + 12), 'xm.header.instruments', 'audio:module:xm', h + 12);
    numFact(caps, facts, 'default_tempo', u16le(bytes, h + 16), 'xm.header.tempo', 'audio:module:xm', h + 16);
    numFact(caps, facts, 'default_bpm', u16le(bytes, h + 18), 'xm.header.bpm', 'audio:module:xm', h + 18);
    return { caps: [...caps], facts };
  },
};

export const it = {
  id: 'it', formats: ['it'],
  extract(bytes) {
    const caps = new Set(['audio:module:it']), facts = [];
    textFact(caps, facts, 'title', trimField(bytes, 4, 30), 'it.header.title', 'meta:text:it', 4);
    numFact(caps, facts, 'orders', u16le(bytes, 32), 'it.header.orders', 'audio:module:it', 32);
    numFact(caps, facts, 'instruments', u16le(bytes, 34), 'it.header.instruments', 'audio:module:it', 34);
    numFact(caps, facts, 'samples', u16le(bytes, 36), 'it.header.samples', 'audio:module:it', 36);
    numFact(caps, facts, 'patterns', u16le(bytes, 38), 'it.header.patterns', 'audio:module:it', 38);
    const ver = u16le(bytes, 40);
    textFact(caps, facts, 'tracker_version', `${ver >> 8}.${String(ver & 0xff).padStart(2, '0')}`, 'it.header.version', 'audio:module:it', 40);
    numFact(caps, facts, 'initial_speed', bytes[48], 'it.header.speed', 'audio:module:it', 48);
    numFact(caps, facts, 'initial_tempo', bytes[49], 'it.header.tempo', 'audio:module:it', 49);
    // song message, if present: length at 54, offset at 56
    const msgLen = u16le(bytes, 54), msgOff = u32le(bytes, 56);
    if (msgLen > 0 && msgOff + msgLen <= bytes.length) {
      const msg = latin1(bytes, msgOff, msgOff + msgLen).replace(/\r/g, '\n').trim();
      if (msg) textFact(caps, facts, 'song_message', msg.slice(0, 1000), 'it.message', 'meta:text:it', msgOff);
    }
    return { caps: [...caps], facts };
  },
};

export const s3m = {
  id: 's3m', formats: ['s3m'],
  extract(bytes) {
    const caps = new Set(['audio:module:s3m']), facts = [];
    textFact(caps, facts, 'title', trimField(bytes, 0, 28), 's3m.header.title', 'meta:text:s3m', 0);
    numFact(caps, facts, 'orders', u16le(bytes, 32), 's3m.header.orders', 'audio:module:s3m', 32);
    numFact(caps, facts, 'instruments', u16le(bytes, 34), 's3m.header.instruments', 'audio:module:s3m', 34);
    numFact(caps, facts, 'patterns', u16le(bytes, 36), 's3m.header.patterns', 'audio:module:s3m', 36);
    numFact(caps, facts, 'initial_speed', bytes[49], 's3m.header.speed', 'audio:module:s3m', 49);
    numFact(caps, facts, 'initial_tempo', bytes[50], 's3m.header.tempo', 'audio:module:s3m', 50);
    let channels = 0;
    for (let i = 0; i < 32; i++) if (bytes[64 + i] !== 255) channels++;
    numFact(caps, facts, 'channels', channels, 's3m.channel-settings', 'audio:module:s3m', 64);
    return { caps: [...caps], facts };
  },
};

// ---------- more chiptune ----------

const PSF_KINDS = { 1: 'psf (playstation)', 2: 'psf2 (playstation 2)', 0x11: 'ssf (saturn)', 0x12: 'dsf (dreamcast)', 0x22: 'gsf (game boy advance)', 0x21: 'usf (nintendo 64)', 0x24: '2sf (nintendo ds)' };

export const psf = {
  id: 'psf', formats: ['psf'],
  extract(bytes) {
    const caps = new Set(['audio:stream:psf']), facts = [];
    textFact(caps, facts, 'psf_kind', PSF_KINDS[bytes[3]] ?? `psf variant 0x${bytes[3].toString(16)}`, 'psf.header.version', 'audio:stream:psf', 3);
    const reserved = u32le(bytes, 4), exe = u32le(bytes, 8);
    numFact(caps, facts, 'reserved_bytes', reserved, 'psf.header.reserved', 'audio:stream:psf', 4);
    numFact(caps, facts, 'compressed_exe_bytes', exe, 'psf.header.exe', 'audio:stream:psf', 8);
    // [TAG] section after the exe: key=value lines
    const tagStart = 16 + reserved + exe;
    if (latin1(bytes, tagStart, tagStart + 5) === '[TAG]') {
      caps.add('meta:text:psf-tag');
      const body = latin1(bytes, tagStart + 5, bytes.length);
      for (const line of body.split(/\r?\n/)) {
        const m = /^([^=]+)=(.*)$/.exec(line.trim());
        if (m) textFact(caps, facts, m[1].trim().toLowerCase().replace(/\s+/g, '_'), m[2].trim(), 'psf.tag', 'meta:text:psf-tag', tagStart);
      }
    }
    return { caps: [...caps], facts };
  },
};

export const ay = {
  id: 'ay', formats: ['ay'],
  extract(bytes) {
    const caps = new Set(['audio:stream:ay']), facts = [];
    textFact(caps, facts, 'platform', 'zx spectrum (ay-3-8910)', 'ay.signature', 'audio:stream:ay', 0);
    // author/misc string pointers at 0x0c/0x0e relative to themselves
    const relStr = (off) => {
      const p = off + (bytes[off] << 8 | bytes[off + 1]);
      if (p <= 0 || p >= bytes.length) return null;
      const end = bytes.indexOf(0, p);
      return trimField(bytes, p, end < 0 ? bytes.length : end);
    };
    textFact(caps, facts, 'author', relStr(0x0c), 'ay.header.author', 'meta:text:ay', 0x0c);
    textFact(caps, facts, 'misc', relStr(0x0e), 'ay.header.misc', 'meta:text:ay', 0x0e);
    if (bytes.length > 0x13) numFact(caps, facts, 'songs', bytes[0x12] + 1, 'ay.header.songs', 'audio:stream:ay', 0x12);
    return { caps: [...caps], facts };
  },
};

export const hes = {
  id: 'hes', formats: ['hes'],
  extract(bytes) {
    const caps = new Set(['audio:stream:hes']), facts = [];
    textFact(caps, facts, 'platform', 'pc engine / turbografx-16', 'hes.signature', 'audio:stream:hes', 0);
    return { caps: [...caps], facts };
  },
};

export const kss = {
  id: 'kss', formats: ['kss'],
  extract(bytes) {
    const caps = new Set(['audio:stream:kss']), facts = [];
    textFact(caps, facts, 'platform', 'msx (ay/psg + scc)', 'kss.signature', 'audio:stream:kss', 0);
    if (latin1(bytes, 0, 4) === 'KSSX' && bytes.length > 0x10) {
      numFact(caps, facts, 'songs', u16le(bytes, 0x0e) + 1, 'kss.header.songs', 'audio:stream:kss', 0x0e);
    }
    return { caps: [...caps], facts };
  },
};

export const sap = {
  id: 'sap', formats: ['sap'],
  extract(bytes) {
    const caps = new Set(['audio:stream:sap']), facts = [];
    textFact(caps, facts, 'platform', 'atari 8-bit (pokey)', 'sap.signature', 'audio:stream:sap', 0);
    // header is text lines until the binary marker
    const head = latin1(bytes, 0, Math.min(bytes.length, 4096));
    for (const line of head.split(/\r?\n/)) {
      const m = /^(AUTHOR|NAME|DATE|SONGS|DEFSONG|TYPE)\s+"?([^"\r\n]+)"?$/i.exec(line.trim());
      if (m) textFact(caps, facts, m[1].toLowerCase(), m[2].trim(), 'sap.header', 'meta:text:sap', 0);
      if (/^\x1a/.test(line)) break;
    }
    return { caps: [...caps], facts };
  },
};

// ---------- platforms identification knew but couldn't read ----------

export const flac = {
  id: 'flac', formats: ['flac'],
  extract(bytes) {
    const caps = new Set(), facts = [];
    let o = 4, last = false;
    while (!last && o + 4 <= bytes.length) {
      last = !!(bytes[o] & 0x80);
      const type = bytes[o] & 0x7f;
      const len = (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3];
      const body = o + 4;
      if (type === 0 && len >= 34) { // streaminfo
        const rate = (bytes[body + 10] << 12) | (bytes[body + 11] << 4) | (bytes[body + 12] >> 4);
        const channels = ((bytes[body + 12] >> 1) & 7) + 1;
        const bps = (((bytes[body + 12] & 1) << 4) | (bytes[body + 13] >> 4)) + 1;
        const total = Number((BigInt(bytes[body + 13] & 0xf) << 32n) | BigInt(u32be(bytes, body + 14)));
        caps.add('audio:format:flac');
        facts.push(fact('audio.format', { channels, sample_rate: rate, bits_per_sample: bps }, 'flac.streaminfo', 'audio:format:flac', body));
        if (rate && total) numFact(caps, facts, 'length_seconds', Math.round(total / rate * 100) / 100, 'flac.streaminfo.total-samples', 'audio:format:flac', body);
        textFact(caps, facts, 'md5_of_audio', Buffer.from(bytes.subarray(body + 18, body + 34)).toString('hex'), 'flac.streaminfo.md5', 'audio:format:flac', body);
      } else if (type === 4) { // vorbis comment
        let p = body;
        const vendorLen = u32le(bytes, p); p += 4;
        textFact(caps, facts, 'vendor', utf8(bytes, p, p + vendorLen), 'flac.vorbis-comment.vendor', 'meta:text:flac-comment', p);
        p += vendorLen;
        const count = u32le(bytes, p); p += 4;
        for (let i = 0; i < count && p + 4 <= bytes.length; i++) {
          const l = u32le(bytes, p); p += 4;
          const s = utf8(bytes, p, p + l); p += l;
          const m = /^([^=]+)=(.*)$/s.exec(s);
          if (m) textFact(caps, facts, m[1].toLowerCase(), m[2].slice(0, 500), 'flac.vorbis-comment', 'meta:text:flac-comment', p);
        }
      } else if (type === 6) {
        caps.add('meta:embedded-picture:flac');
        facts.push(fact('meta.text', { key: 'embedded_picture', value: `${len} bytes` }, 'flac.picture-block', 'meta:embedded-picture:flac', o));
      }
      o = body + len;
    }
    return { caps: [...caps], facts };
  },
};

function vorbisComments(bytes, p, caps, facts, source, cap) {
  const vendorLen = u32le(bytes, p); p += 4 + vendorLen;
  const count = u32le(bytes, p); p += 4;
  for (let i = 0; i < count && p + 4 <= bytes.length; i++) {
    const l = u32le(bytes, p); p += 4;
    const s = utf8(bytes, p, p + l); p += l;
    const m = /^([^=]+)=(.*)$/s.exec(s);
    if (m) textFact(caps, facts, m[1].toLowerCase(), m[2].slice(0, 500), source, cap, p);
  }
}

export const ogg = {
  id: 'ogg', formats: ['ogg'],
  extract(bytes) {
    const caps = new Set(['container:pages:ogg']), facts = [];
    // walk pages, reassemble the first two packets (id + comment)
    let o = 0, pages = 0;
    const packets = [];
    let current = [];
    while (o + 27 <= bytes.length && latin1(bytes, o, o + 4) === 'OggS' && pages < 10000) {
      const segments = bytes[o + 26];
      let size = 0;
      for (let i = 0; i < segments; i++) size += bytes[o + 27 + i];
      if (packets.length < 2) {
        let p = o + 27 + segments;
        for (let i = 0; i < segments; i++) {
          current.push(bytes.subarray(p, p + bytes[o + 27 + i]));
          p += bytes[o + 27 + i];
          if (bytes[o + 27 + i] < 255) { packets.push(Buffer.concat(current)); current = []; }
        }
      }
      o += 27 + segments + size;
      pages++;
    }
    numFact(caps, facts, 'pages', pages, 'ogg.page-walk', 'container:pages:ogg', 0);
    const id = packets[0];
    if (id) {
      if (latin1(id, 1, 7) === 'vorbis') {
        caps.add('audio:format:ogg-vorbis');
        facts.push(fact('audio.format', { channels: id[11], sample_rate: u32le(id, 12), bits_per_sample: null }, 'ogg.vorbis-id', 'audio:format:ogg-vorbis', 0));
        const c = packets[1];
        if (c && latin1(c, 1, 7) === 'vorbis') vorbisComments(c, 7, caps, facts, 'ogg.vorbis-comment', 'meta:text:ogg-comment');
      } else if (latin1(id, 0, 8) === 'OpusHead') {
        caps.add('audio:format:ogg-opus');
        facts.push(fact('audio.format', { channels: id[9], sample_rate: 48000, bits_per_sample: null }, 'ogg.opus-id', 'audio:format:ogg-opus', 0));
        const c = packets[1];
        if (c && latin1(c, 0, 8) === 'OpusTags') vorbisComments(c, 8, caps, facts, 'ogg.opus-tags', 'meta:text:ogg-comment');
      } else if (latin1(id, 0, 5) === '\x7fFLAC') {
        textFact(caps, facts, 'codec', 'flac in ogg', 'ogg.id-packet', 'container:pages:ogg', 0);
      }
    }
    return { caps: [...caps], facts, logicalEnd: Math.min(o, bytes.length) };
  },
};

export const mp4 = {
  id: 'mp4', formats: ['mp4'],
  extract(bytes) {
    const caps = new Set(['container:boxes:mp4']), facts = [];
    const brand = latin1(bytes, 8, 12).trim();
    textFact(caps, facts, 'major_brand', brand, 'mp4.ftyp', 'container:boxes:mp4', 8);
    const walk = (start, end, depth) => {
      let o = start;
      while (o + 8 <= end && o + 8 <= bytes.length) {
        let size = u32be(bytes, o);
        const type = latin1(bytes, o + 4, o + 8);
        let header = 8;
        if (size === 1) { size = Number(BigInt(u32be(bytes, o + 8)) << 32n | BigInt(u32be(bytes, o + 12))); header = 16; }
        if (size === 0) size = end - o;
        if (size < header) break;
        facts.push(fact('structure.chunk', { type, length: size }, 'mp4.box', 'container:boxes:mp4', o));
        if (type === 'mvhd') {
          const ver = bytes[o + header];
          const scale = ver === 1 ? u32be(bytes, o + header + 20) : u32be(bytes, o + header + 12);
          const dur = ver === 1 ? Number(BigInt(u32be(bytes, o + header + 24)) << 32n | BigInt(u32be(bytes, o + header + 28))) : u32be(bytes, o + header + 16);
          if (scale) numFact(caps, facts, 'length_seconds', Math.round(dur / scale * 100) / 100, 'mp4.mvhd', 'container:boxes:mp4', o);
        }
        if (type === 'tkhd') {
          const w = u32be(bytes, o + size - 8) / 65536, h = u32be(bytes, o + size - 4) / 65536;
          if (w && h) {
            caps.add('image:dimensions:mp4-track');
            facts.push(fact('image.dimensions', { width: w, height: h }, 'mp4.tkhd', 'image:dimensions:mp4-track', o));
          }
        }
        if (type === 'hdlr') {
          textFact(caps, facts, 'handler', latin1(bytes, o + header + 8, o + header + 12), 'mp4.hdlr', 'container:boxes:mp4', o);
        }
        if (depth < 4 && ['moov', 'trak', 'mdia', 'minf', 'stbl', 'udta'].includes(type)) {
          walk(o + header, o + size, depth + 1);
        }
        o += size;
      }
      return o;
    };
    const end = walk(0, bytes.length, 0);
    return { caps: [...caps], facts, logicalEnd: Math.min(end, bytes.length) };
  },
};

export const ebml = {
  id: 'ebml', formats: ['ebml'],
  extract(bytes) {
    const caps = new Set(['container:elements:ebml']), facts = [];
    const vint = (p, keepMarker) => {
      if (p >= bytes.length) return [0, p];
      let mask = 0x80, len = 1;
      while (len <= 8 && !(bytes[p] & mask)) { mask >>= 1; len++; }
      let v = keepMarker ? bytes[p] : bytes[p] & (mask - 1);
      for (let i = 1; i < len; i++) v = v * 256 + bytes[p + i];
      return [v, p + len, len];
    };
    const walk = (start, end, depth) => {
      let o = start;
      while (o < end && o < bytes.length) {
        const [id, afterId] = vint(o, true);
        const [size, afterSize] = vint(afterId, false);
        const body = afterSize;
        const unknown = size === 2 ** (7 * (afterSize - afterId)) - 1;
        const elemEnd = unknown ? end : Math.min(body + size, end);
        if (id === 0x4282) textFact(caps, facts, 'doc_type', utf8(bytes, body, elemEnd), 'ebml.doctype', 'container:elements:ebml', o);
        if (id === 0x4489) { // duration, float
          const buf = Buffer.from(bytes.subarray(body, elemEnd));
          const v = buf.length === 4 ? buf.readFloatBE(0) : buf.length === 8 ? buf.readDoubleBE(0) : null;
          if (v) numFact(caps, facts, 'duration_timecode_units', Math.round(v * 100) / 100, 'ebml.info.duration', 'container:elements:ebml', o);
        }
        if (id === 0x86) textFact(caps, facts, 'codec_id', utf8(bytes, body, elemEnd), 'ebml.track.codec', 'container:elements:ebml', o);
        if (id === 0x536e) textFact(caps, facts, 'track_name', utf8(bytes, body, elemEnd), 'ebml.track.name', 'container:elements:ebml', o);
        if (id === 0x22b59c) textFact(caps, facts, 'track_language', utf8(bytes, body, elemEnd), 'ebml.track.language', 'container:elements:ebml', o);
        if (depth < 5 && [0x1a45dfa3, 0x18538067, 0x1549a966, 0x1654ae6b, 0xae, 0x1254c367, 0x7373].includes(id)) {
          walk(body, elemEnd, depth + 1);
        }
        if (unknown) break;
        o = elemEnd;
      }
    };
    walk(0, bytes.length, 0);
    return { caps: [...caps], facts };
  },
};

export const gif = {
  id: 'gif', formats: ['gif'],
  extract(bytes) {
    const caps = new Set(['image:dimensions:gif']), facts = [];
    textFact(caps, facts, 'gif_version', latin1(bytes, 3, 6), 'gif.header', 'image:dimensions:gif', 3);
    facts.push(fact('image.dimensions', { width: u16le(bytes, 6), height: u16le(bytes, 8) }, 'gif.logical-screen', 'image:dimensions:gif', 6));
    let o = 13;
    if (bytes[10] & 0x80) o += 3 * 2 ** ((bytes[10] & 7) + 1);
    let frames = 0, loop = null;
    const subBlocks = (p) => { while (p < bytes.length && bytes[p]) p += 1 + bytes[p]; return p + 1; };
    while (o < bytes.length) {
      const marker = bytes[o];
      if (marker === 0x3b) { o++; break; }
      if (marker === 0x2c) {
        frames++;
        o += 10;
        if (bytes[o - 1] & 0x80) o += 3 * 2 ** ((bytes[o - 1] & 7) + 1);
        o += 1; // lzw min code size
        o = subBlocks(o);
      } else if (marker === 0x21) {
        const label = bytes[o + 1];
        if (label === 0xfe) {
          let p = o + 2, text = '';
          while (p < bytes.length && bytes[p]) { text += latin1(bytes, p + 1, p + 1 + bytes[p]); p += 1 + bytes[p]; }
          textFact(caps, facts, 'comment', text.slice(0, 500), 'gif.comment-extension', 'meta:text:gif-comment', o);
          o = p + 1;
        } else if (label === 0xff) {
          const appLen = bytes[o + 2];
          const app = latin1(bytes, o + 3, o + 3 + appLen);
          if (app.startsWith('NETSCAPE')) {
            caps.add('image:animation:gif');
            loop = u16le(bytes, o + 3 + appLen + 2);
          }
          o = subBlocks(o + 3 + appLen);
        } else {
          o = subBlocks(o + 2);
        }
      } else break;
    }
    numFact(caps, facts, 'frames', frames, 'gif.frame-walk', 'image:dimensions:gif', 0);
    if (frames > 1) caps.add('image:animation:gif');
    if (loop !== null) numFact(caps, facts, 'loop_count', loop === 0 ? 'forever' : loop, 'gif.netscape-extension', 'image:animation:gif', 0);
    return { caps: [...caps], facts, logicalEnd: Math.min(o, bytes.length) };
  },
};

export const bmp = {
  id: 'bmp', formats: ['bmp'],
  extract(bytes) {
    const caps = new Set(['image:dimensions:bmp']), facts = [];
    const dib = u32le(bytes, 14);
    if (dib >= 40) {
      facts.push(fact('image.dimensions', { width: u32le(bytes, 18), height: Math.abs(u32le(bytes, 22) | 0) }, 'bmp.dib-header', 'image:dimensions:bmp', 14));
      numFact(caps, facts, 'bits_per_pixel', u16le(bytes, 28), 'bmp.dib-header', 'image:dimensions:bmp', 28);
    }
    return { caps: [...caps], facts, logicalEnd: Math.min(u32le(bytes, 2), bytes.length) || bytes.length };
  },
};

const ELF_MACHINES = { 3: 'x86', 62: 'x86-64', 40: 'arm', 183: 'aarch64', 243: 'risc-v', 8: 'mips', 20: 'powerpc', 21: 'powerpc64' };

export const elf = {
  id: 'elf', formats: ['elf'],
  extract(bytes) {
    const caps = new Set(['binary:elf']), facts = [];
    textFact(caps, facts, 'elf_class', bytes[4] === 2 ? '64-bit' : '32-bit', 'elf.ident', 'binary:elf', 4);
    textFact(caps, facts, 'endianness', bytes[5] === 2 ? 'big' : 'little', 'elf.ident', 'binary:elf', 5);
    const be = bytes[5] === 2;
    const u16 = be ? u16be : u16le;
    const types = { 1: 'relocatable', 2: 'executable', 3: 'shared object / pie', 4: 'core dump' };
    textFact(caps, facts, 'elf_type', types[u16(bytes, 16)] ?? String(u16(bytes, 16)), 'elf.header.type', 'binary:elf', 16);
    textFact(caps, facts, 'machine', ELF_MACHINES[u16(bytes, 18)] ?? String(u16(bytes, 18)), 'elf.header.machine', 'binary:elf', 18);
    return { caps: [...caps], facts };
  },
};

const PE_MACHINES = { 0x8664: 'x86-64', 0x14c: 'x86', 0xaa64: 'arm64', 0x1c0: 'arm' };

export const pe = {
  id: 'pe', formats: ['pe'],
  extract(bytes) {
    const caps = new Set(['binary:pe']), facts = [];
    const peOff = u32le(bytes, 0x3c);
    if (latin1(bytes, peOff, peOff + 4) !== 'PE\0\0') {
      textFact(caps, facts, 'pe_kind', 'dos executable (no pe header)', 'pe.dos-header', 'binary:pe', 0);
      return { caps: [...caps], facts };
    }
    const machine = u16le(bytes, peOff + 4);
    textFact(caps, facts, 'machine', PE_MACHINES[machine] ?? `0x${machine.toString(16)}`, 'pe.coff-header', 'binary:pe', peOff);
    const sections = u16le(bytes, peOff + 6);
    numFact(caps, facts, 'sections', sections, 'pe.coff-header', 'binary:pe', peOff);
    const stamp = u32le(bytes, peOff + 8);
    if (stamp) {
      caps.add('meta:timestamp:pe');
      facts.push(fact('meta.timestamp', new Date(stamp * 1000).toISOString(), 'pe.coff-header.timestamp', 'meta:timestamp:pe', peOff + 8));
    }
    const chars = u16le(bytes, peOff + 22);
    textFact(caps, facts, 'pe_kind', chars & 0x2000 ? 'dll' : 'executable', 'pe.coff-header.characteristics', 'binary:pe', peOff);
    const optSize = u16le(bytes, peOff + 20);
    let o = peOff + 24 + optSize;
    caps.add('container:sections:pe');
    for (let i = 0; i < sections && o + 40 <= bytes.length; i++, o += 40) {
      facts.push(fact('structure.entry', {
        name: trimField(bytes, o, o + 8), size: u32le(bytes, o + 16), virtual_size: u32le(bytes, o + 8),
      }, 'pe.section-table', 'container:sections:pe', o));
    }
    return { caps: [...caps], facts };
  },
};

export const gzip = {
  id: 'gzip', formats: ['gzip'],
  extract(bytes) {
    const caps = new Set(['container:gzip']), facts = [];
    const flags = bytes[3];
    const mtime = u32le(bytes, 4);
    if (mtime) {
      caps.add('meta:timestamp:gzip');
      facts.push(fact('meta.timestamp', new Date(mtime * 1000).toISOString(), 'gzip.header.mtime', 'meta:timestamp:gzip', 4));
    }
    let o = 10;
    if (flags & 4) o += 2 + u16le(bytes, o);
    if (flags & 8) {
      const end = bytes.indexOf(0, o);
      textFact(caps, facts, 'original_filename', latin1(bytes, o, end), 'gzip.header.filename', 'meta:text:gzip', o);
      o = end + 1;
    }
    if (flags & 16) {
      const end = bytes.indexOf(0, o);
      textFact(caps, facts, 'comment', latin1(bytes, o, end), 'gzip.header.comment', 'meta:text:gzip', o);
      o = end + 1;
    }
    if (bytes.length >= 8) {
      numFact(caps, facts, 'uncompressed_size_mod_2_32', u32le(bytes, bytes.length - 4), 'gzip.footer.isize', 'container:gzip', bytes.length - 4);
    }
    let entries = [];
    try {
      const data = gunzipSync(bytes, { maxOutputLength: 64 * 1024 * 1024 });
      const nameFact = facts.find(f => f.value?.key === 'original_filename');
      entries = [{ name: nameFact?.value.value ?? 'gunzipped', size: data.length, bytes: data }];
    } catch (err) {
      entries = [{ name: 'gunzipped', size: null, reason: `gunzip failed: ${err.message}` }];
    }
    return { caps: [...caps], facts, entries };
  },
};

export const sevenZip = {
  id: '7z', formats: ['7z'],
  extract(bytes) {
    const caps = new Set(['container:7z']), facts = [];
    textFact(caps, facts, 'format_version', `${bytes[6]}.${bytes[7]}`, '7z.signature-header', 'container:7z', 6);
    return { caps: [...caps], facts };
  },
};

export const xz = {
  id: 'xz', formats: ['xz'],
  extract(bytes) {
    const caps = new Set(['container:xz']), facts = [];
    const checks = { 0: 'none', 1: 'crc32', 4: 'crc64', 10: 'sha256' };
    textFact(caps, facts, 'integrity_check', checks[bytes[7] & 0xf] ?? String(bytes[7] & 0xf), 'xz.stream-flags', 'container:xz', 7);
    return { caps: [...caps], facts };
  },
};

export const zstd = {
  id: 'zstd', formats: ['zstd'],
  extract(bytes) {
    const caps = new Set(['container:zstd']), facts = [];
    const desc = bytes[4];
    const fcsField = desc >> 6;
    const singleSegment = !!(desc & 0x20);
    let o = 5;
    if (!singleSegment) o += 1; // window descriptor
    if (desc & 4) o += 4; // dictionary id flag low bits simplified below
    const dictFlag = desc & 3;
    o = 5 + (singleSegment ? 0 : 1) + [0, 1, 2, 4][dictFlag];
    let contentSize = null;
    if (fcsField === 0 && singleSegment) contentSize = bytes[o];
    else if (fcsField === 1) contentSize = u16le(bytes, o) + 256;
    else if (fcsField === 2) contentSize = u32le(bytes, o);
    else if (fcsField === 3) contentSize = Number(BigInt(u32le(bytes, o)) | BigInt(u32le(bytes, o + 4)) << 32n);
    if (contentSize !== null) numFact(caps, facts, 'uncompressed_size', contentSize, 'zstd.frame-header', 'container:zstd', o);
    return { caps: [...caps], facts };
  },
};

export const sqlite = {
  id: 'sqlite', formats: ['sqlite'],
  extract(bytes) {
    const caps = new Set(['database:sqlite']), facts = [];
    let pageSize = u16be(bytes, 16);
    if (pageSize === 1) pageSize = 65536;
    numFact(caps, facts, 'page_size', pageSize, 'sqlite.header', 'database:sqlite', 16);
    numFact(caps, facts, 'pages', u32be(bytes, 28), 'sqlite.header', 'database:sqlite', 28);
    numFact(caps, facts, 'schema_cookie', u32be(bytes, 40), 'sqlite.header', 'database:sqlite', 40);
    numFact(caps, facts, 'user_version', u32be(bytes, 60), 'sqlite.header', 'database:sqlite', 60);
    const enc = { 1: 'utf-8', 2: 'utf-16le', 3: 'utf-16be' }[u32be(bytes, 56)];
    textFact(caps, facts, 'text_encoding', enc, 'sqlite.header', 'database:sqlite', 56);
    return { caps: [...caps], facts };
  },
};

const WASM_SECTIONS = ['custom', 'type', 'import', 'function', 'table', 'memory', 'global', 'export', 'start', 'element', 'code', 'data', 'data-count'];

export const wasm = {
  id: 'wasm', formats: ['wasm'],
  extract(bytes) {
    const caps = new Set(['binary:wasm']), facts = [];
    numFact(caps, facts, 'wasm_version', u32le(bytes, 4), 'wasm.header', 'binary:wasm', 4);
    const vint = (p) => {
      let v = 0, shift = 0;
      while (p < bytes.length) {
        const b = bytes[p++];
        v += (b & 0x7f) * 2 ** shift;
        if (!(b & 0x80)) break;
        shift += 7;
      }
      return [v, p];
    };
    let o = 8;
    caps.add('container:sections:wasm');
    while (o < bytes.length) {
      const id = bytes[o++];
      let size; [size, o] = vint(o);
      let name = WASM_SECTIONS[id] ?? `section-${id}`;
      if (id === 0) {
        let nameLen, p;
        [nameLen, p] = vint(o);
        name = `custom:${utf8(bytes, p, p + nameLen)}`;
      }
      facts.push(fact('structure.chunk', { type: name, length: size }, 'wasm.section', 'container:sections:wasm', o));
      o += size;
    }
    return { caps: [...caps], facts, logicalEnd: Math.min(o, bytes.length) };
  },
};

export const MORE_PLUGINS = [
  mod, xm, it, s3m, psf, ay, hes, kss, sap,
  flac, ogg, mp4, ebml, gif, bmp, elf, pe, gzip, sevenZip, xz, zstd, sqlite, wasm,
];

export const nsfe = {
  id: 'nsfe', formats: ['nsfe'],
  extract(bytes) {
    const caps = new Set(['audio:tracks:nsfe']), facts = [];
    let o = 4;
    while (o + 8 <= bytes.length) {
      const size = u32le(bytes, o);
      const type = latin1(bytes, o + 4, o + 8);
      const body = o + 8;
      facts.push(fact('structure.chunk', { type, length: size }, 'nsfe.chunk', 'audio:tracks:nsfe', o));
      if (type === 'INFO' && size >= 10) {
        numFact(caps, facts, 'songs', bytes[body + 8], 'nsfe.info.songs', 'audio:tracks:nsfe', body);
        numFact(caps, facts, 'starting_song', bytes[body + 9] + 1, 'nsfe.info.start', 'audio:tracks:nsfe', body);
        const chips = [];
        if (bytes[body + 7] & 1) chips.push('VRC6');
        if (bytes[body + 7] & 2) chips.push('VRC7');
        if (bytes[body + 7] & 4) chips.push('FDS');
        if (bytes[body + 7] & 8) chips.push('MMC5');
        if (bytes[body + 7] & 16) chips.push('Namco 163');
        if (bytes[body + 7] & 32) chips.push('Sunsoft 5B');
        if (chips.length) textFact(caps, facts, 'expansion_chips', chips.join(', '), 'nsfe.info.chips', 'audio:expansion-chips:nsfe', body);
      }
      if (type === 'auth') {
        const parts = latin1(bytes, body, body + size).split('\0');
        const keys = ['title', 'artist', 'copyright', 'ripper'];
        parts.forEach((v, i) => { if (keys[i]) textFact(caps, facts, keys[i], v.trim(), 'nsfe.auth', 'meta:text:nsfe', body); });
      }
      if (type === 'tlbl') {
        const labels = latin1(bytes, body, body + size).split('\0').filter(Boolean);
        if (labels.length) textFact(caps, facts, 'track_labels', labels.join(' | ').slice(0, 500), 'nsfe.tlbl', 'meta:text:nsfe', body);
      }
      o = body + size;
      if (type === 'NEND') break;
    }
    return { caps: [...caps], facts, logicalEnd: Math.min(o, bytes.length) };
  },
};
MORE_PLUGINS.push(nsfe);


export const tar = {
  id: 'tar', formats: ['tar'],
  extract(bytes) {
    const caps = new Set(['container:entries:tar']), facts = [], entries = [];
    let o = 0;
    const octal = (a, z) => parseInt(latin1(bytes, a, z).replace(/\0.*$/s, '').trim() || '0', 8) || 0;
    while (o + 512 <= bytes.length) {
      const name = trimField(bytes, o, o + 100);
      if (!name) break;
      const size = octal(o + 124, o + 136);
      const mtime = octal(o + 136, o + 148);
      const type = String.fromCharCode(bytes[o + 156] || 48);
      const prefix = trimField(bytes, o + 345, o + 500);
      const full = prefix ? `${prefix}/${name}` : name;
      const iso = mtime ? new Date(mtime * 1000).toISOString() : null;
      facts.push(fact('structure.entry', { name: full, size, modified: iso, directory: type === '5' }, 'tar.header', 'container:entries:tar', o));
      if (iso) { caps.add('meta:timestamp:tar-entry'); facts.push(fact('meta.timestamp', iso, `tar.entry.${full}`, 'meta:timestamp:tar-entry', o)); }
      if (type === '0' || type === '\0') {
        entries.push({ name: full, size, bytes: Buffer.from(bytes.subarray(o + 512, o + 512 + size)) });
      }
      o += 512 + Math.ceil(size / 512) * 512;
      if (entries.length >= 2000) break;
    }
    numFact(caps, facts, 'entry_count', entries.length, 'tar.walk', 'container:entries:tar', 0);
    return { caps: [...caps], facts, entries, logicalEnd: Math.min(o + 1024, bytes.length) };
  },
};
MORE_PLUGINS.push(tar);
