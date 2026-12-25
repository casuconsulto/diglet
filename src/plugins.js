// filetype plugins: extractor + capability advertisement from observation.
// a plugin only advertises a cap when this file actually has the thing.
// no external binaries; node builtins only (crypto, zlib).

import { createHash } from 'node:crypto';
import { inflateSync, inflateRawSync } from 'node:zlib';
import { SIGNATURES } from './identify.js';
import { exifFacts, iccFacts, xmpFacts } from './exif.js';

const fact = (kind, value, source, cap, offset) =>
  ({ kind, value, source, cap, ...(offset !== undefined ? { offset } : {}) });
const latin1 = (b, a, z) => Buffer.from(b.subarray(a, z)).toString('latin1');
const utf8 = (b, a, z) => Buffer.from(b.subarray(a, z)).toString('utf8');
const u32be = (b, o) => (b[o] * 2 ** 24 + b[o + 1] * 2 ** 16 + b[o + 2] * 256 + b[o + 3]) >>> 0;
const u16be = (b, o) => b[o] * 256 + b[o + 1];
const u32le = (b, o) => (b[o] + b[o + 1] * 256 + b[o + 2] * 2 ** 16 + b[o + 3] * 2 ** 24) >>> 0;
const u16le = (b, o) => b[o] + b[o + 1] * 256;

// ---------- generic: runs on everything ----------

function entropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Float64Array(256);
  for (const v of bytes) counts[v]++;
  let h = 0;
  for (const c of counts) if (c) { const p = c / bytes.length; h -= p * Math.log2(p); }
  return Math.round(h * 1000) / 1000;
}

// strings are a first-class output, not just a count: the report
// carries the actual strings (offset + encoding), capped for payload
// sanity, with the true total always counted. the web browser
// re-extracts the full list client-side from the captured file.
export const STRING_CAPS = { stored: 2000, len: 200, interesting: 200, minLength: 4 };

export function extractStrings(bytes) {
  const items = [];
  let total = 0;
  const push = (text, offset, encoding) => {
    total++;
    if (items.length < STRING_CAPS.stored) {
      items.push({ text: text.slice(0, STRING_CAPS.len), offset, encoding });
    }
  };
  let run = [], start = 0;
  const flush = () => {
    if (run.length >= STRING_CAPS.minLength) push(String.fromCharCode(...run), start, 'ascii');
    run = [];
  };
  for (let i = 0; i < bytes.length; i++) {
    const v = bytes[i];
    if (v >= 0x20 && v < 0x7f) { if (!run.length) start = i; run.push(v); }
    else flush();
  }
  flush();
  let run16 = [], start16 = 0;
  const flush16 = () => {
    if (run16.length >= STRING_CAPS.minLength) push(String.fromCharCode(...run16), start16, 'utf16le');
    run16 = [];
  };
  for (let align = 0; align < 2; align++) { for (let i = align; i + 1 < bytes.length; i += 2) {
    if (bytes[i] >= 0x20 && bytes[i] < 0x7f && bytes[i + 1] === 0) {
      if (!run16.length) start16 = i;
      run16.push(bytes[i]);
    } else flush16();
  } flush16(); }
  items.sort((a, b) => a.offset - b.offset);
  return { total, stored: items.length, truncated: total > items.length, items };
}

const INTERESTING = [
  ['string.url', /https?:\/\/[^\s"'<>)\]]+/g],
  ['string.email', /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi],
  ['string.path', /(?:[a-z]:\\|\/(?:home|users|etc|var|tmp|usr|opt|root)\/)[^\s"'<>]*/gi],
  ['string.keylike', /(?:api[_-]?key|secret|token|password|passwd|bearer)\s*[:=]\s*\S+/gi],
  ['string.keylike', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ['string.keylike', /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,})\b/g],
];

export const generic = {
  id: 'generic',
  formats: ['*'],
  extract(bytes, { identity } = {}) {
    const caps = new Set(['bytes:hashes:generic', 'bytes:entropy:generic']);
    const facts = [
      fact('hash', createHash('sha256').update(bytes).digest('hex'), 'generic.sha256', 'bytes:hashes:generic'),
      fact('hash', createHash('sha1').update(bytes).digest('hex'), 'generic.sha1', 'bytes:hashes:generic'),
      fact('bytes.entropy', entropy(bytes), 'generic.entropy', 'bytes:entropy:generic'),
    ];
    // entropy windows: spikes worth a look (packed/encrypted regions)
    const W = 4096, spikes = [];
    for (let o = 0; o + 512 <= bytes.length && spikes.length < 20; o += W) {
      const h = entropy(bytes.subarray(o, Math.min(o + W, bytes.length)));
      if (h > 7.5) spikes.push({ offset: o, entropy: h });
    }
    if (spikes.length) {
      caps.add('bytes:entropy-spikes:generic');
      for (const s of spikes) facts.push(fact('bytes.entropy', s.entropy, 'generic.entropy-window', 'bytes:entropy-spikes:generic', s.offset));
    }
    const strings = extractStrings(bytes);
    if (strings.total) {
      caps.add('bytes:strings:generic');
      facts.push(fact('meta.number', strings.total, 'generic.string-count', 'bytes:strings:generic'));
      const seen = new Set();
      for (const s of strings.items) {
        for (const [kind, re] of INTERESTING) {
          for (const m of s.text.matchAll(re)) {
            const key = kind + m[0];
            if (seen.has(key) || seen.size >= STRING_CAPS.interesting) continue;
            seen.add(key);
            caps.add('bytes:interesting-strings:generic');
            facts.push(fact(kind, m[0].slice(0, STRING_CAPS.len), `generic.strings.${s.encoding}`, 'bytes:interesting-strings:generic', s.offset));
          }
        }
      }
    }
    // carving: known signatures at nonzero offsets
    const embedded = [];
    for (const { format, sig } of SIGNATURES) {
      if (sig.length < 3) continue; // 2-byte sigs carve noise
      if (format === identity?.format) continue; // own structure, not embedded
      outer: for (let i = 1; i + sig.length <= bytes.length && embedded.length < 50; i++) {
        for (let j = 0; j < sig.length; j++) if (bytes[i + j] !== sig[j]) continue outer;
        embedded.push({ format, offset: i });
        i += sig.length;
      }
    }
    if (embedded.length) {
      caps.add('bytes:embedded-signatures:generic');
      for (const e of embedded) facts.push(fact('bytes.embedded', e.format, 'generic.carve', 'bytes:embedded-signatures:generic', e.offset));
    }
    return { caps: [...caps], facts, strings };
  },
};

// ---------- png ----------

export const png = {
  id: 'png', formats: ['png'],
  extract(bytes) {
    const caps = new Set(['structure:chunks:png']);
    const facts = [];
    let o = 8, logicalEnd = null, truncated = false;
    while (o + 8 <= bytes.length) {
      const len = u32be(bytes, o), type = latin1(bytes, o + 4, o + 8);
      if (!/^[a-zA-Z]{4}$/.test(type)) break;
      facts.push(fact('structure.chunk', { type, length: len }, 'png.chunk', 'structure:chunks:png', o));
      if (o + 12 + len > bytes.length) { truncated = true; break; }
      const d = o + 8;
      if (type === 'IHDR' && len >= 13) {
        caps.add('image:dimensions:png');
        facts.push(fact('image.dimensions', { width: u32be(bytes, d), height: u32be(bytes, d + 4), bit_depth: bytes[d + 8], color_type: bytes[d + 9] }, 'png.ihdr', 'image:dimensions:png', o));
      } else if ((type === 'tEXt' || type === 'iTXt') && len > 0) {
        const nul = bytes.indexOf(0, d);
        if (nul > d && nul < d + len) {
          caps.add('meta:text:png-text');
          const key = latin1(bytes, d, nul);
          const val = type === 'tEXt' ? latin1(bytes, nul + 1, d + len) : utf8(bytes, nul + 1, d + len).replace(/^[\x00-\x1f]+/, '');
          facts.push(fact('meta.text', { key, value: val.slice(0, 500) }, 'png.text', 'meta:text:png-text', o));
          if (/creation|date|time/i.test(key)) {
            caps.add('meta:timestamp:png-text');
            facts.push(fact('meta.timestamp', val.slice(0, 64), `png.text.${key}`, 'meta:timestamp:png-text', o));
          }
        }
      } else if (type === 'zTXt' && len > 2) {
        const nul = bytes.indexOf(0, d);
        if (nul > d && nul < d + len) {
          try {
            const val = inflateSync(bytes.subarray(nul + 2, d + len), { maxOutputLength: 1 << 20 }).toString('latin1');
            caps.add('meta:text:png-text');
            facts.push(fact('meta.text', { key: latin1(bytes, d, nul), value: val.slice(0, 500) }, 'png.ztxt', 'meta:text:png-text', o));
          } catch { /* hostile chunk: skip */ }
        }
      } else if (type === 'tIME' && len >= 7) {
        caps.add('meta:timestamp:png-time');
        const iso = `${u16be(bytes, d)}-${String(bytes[d + 2]).padStart(2, '0')}-${String(bytes[d + 3]).padStart(2, '0')}T${String(bytes[d + 4]).padStart(2, '0')}:${String(bytes[d + 5]).padStart(2, '0')}:${String(bytes[d + 6]).padStart(2, '0')}Z`;
        facts.push(fact('meta.timestamp', iso, 'png.time', 'meta:timestamp:png-time', o));
      } else if (type === 'eXIf') {
        const r = exifFacts(bytes.subarray(d, d + len), 'png.exif', o);
        if (r.facts.length) caps.add('meta:exif:png');
        for (const c of r.caps) caps.add(c);
        facts.push(...r.facts);
      } else if (type === 'iCCP' && len > 2) {
        const nul = bytes.indexOf(0, d);
        if (nul > d && nul < d + len) {
          caps.add('meta:icc:png');
          const profileName = latin1(bytes, d, nul);
          try {
            const profile = inflateSync(bytes.subarray(nul + 2, d + len), { maxOutputLength: 4 << 20 });
            const icc = iccFacts(profile, 'png.icc', o);
            if (icc.length) icc[0].value.profile_name = profileName;
            else facts.push(fact('meta.icc', { profile_name: profileName, size: profile.length }, 'png.icc', 'meta:icc:png', o));
            facts.push(...icc);
          } catch {
            facts.push(fact('meta.icc', { profile_name: profileName }, 'png.icc', 'meta:icc:png', o));
          }
        }
      } else if (type === 'caBX' || type === 'caNv') {
        caps.add('provenance:c2pa:png');
        facts.push(fact('meta.text', { key: 'c2pa_manifest_box', value: `${type} ${len} bytes` }, 'png.c2pa', 'provenance:c2pa:png', o));
      }
      if (type === 'iTXt' && len > 0) {
        const nul = bytes.indexOf(0, d);
        if (nul > d && latin1(bytes, d, nul) === 'XML:com.adobe.xmp') {
          caps.add('meta:xmp:png');
          const packet = utf8(bytes, nul + 1, d + len).replace(/^[\x00-\x1f]+/, '');
          const xf = xmpFacts(packet, 'png.xmp', o);
          for (const f of xf) caps.add(f.cap);
          facts.push(...xf);
        }
      }
      o += 12 + len;
      if (type === 'IEND') { logicalEnd = o; break; }
    }
    return { caps: [...caps], facts, logicalEnd, truncated };
  },
};

// ---------- jpeg + exif ----------

export const jpeg = {
  id: 'jpeg', formats: ['jpeg'],
  extract(bytes) {
    const caps = new Set(['structure:segments:jpeg']);
    const facts = [];
    const iccParts = [];
    let o = 2, logicalEnd = null, truncated = false;
    while (o + 4 <= bytes.length) {
      if (bytes[o] !== 0xff) break;
      const marker = bytes[o + 1];
      if (marker === 0xd9) { logicalEnd = o + 2; break; }
      if (marker === 0xda) { // SOS: scan data follows; find EOI
        caps.add('image:scan-data:jpeg');
        const eoi = bytes.lastIndexOf(0xd9);
        if (eoi > o && bytes[eoi - 1] === 0xff) logicalEnd = eoi + 1;
        break;
      }
      const len = u16be(bytes, o + 2);
      if (len < 2 || o + 2 + len > bytes.length) { truncated = true; break; }
      const d = o + 4, segLen = len - 2;
      facts.push(fact('structure.chunk', { type: 'ff' + marker.toString(16).padStart(2, '0'), length: segLen }, 'jpeg.segment', 'structure:segments:jpeg', o));
      if ((marker === 0xc0 || marker === 0xc2) && segLen >= 5) {
        caps.add('image:dimensions:jpeg');
        facts.push(fact('image.dimensions', { height: u16be(bytes, d + 1), width: u16be(bytes, d + 3) }, 'jpeg.sof', 'image:dimensions:jpeg', o));
      } else if (marker === 0xe1 && latin1(bytes, d, d + 6) === 'Exif\0\0') {
        const r = exifFacts(bytes.subarray(d + 6, d + segLen), 'jpeg.exif', o);
        if (r.facts.length) caps.add('meta:exif:jpeg');
        for (const c of r.caps) caps.add(c);
        facts.push(...r.facts);
      } else if (marker === 0xe1 && latin1(bytes, d, d + 29) === 'http://ns.adobe.com/xap/1.0/\0') {
        caps.add('meta:xmp:jpeg');
        const xf = xmpFacts(bytes.subarray(d + 29, d + segLen), 'jpeg.xmp', o);
        for (const f of xf) caps.add(f.cap);
        facts.push(...xf);
      } else if (marker === 0xe2 && latin1(bytes, d, d + 12) === 'ICC_PROFILE\0') {
        // icc profiles can span segments: byte 12 = seq, 13 = total
        iccParts.push({ seq: bytes[d + 12], total: bytes[d + 13], data: bytes.subarray(d + 14, d + segLen), offset: o });
      } else if (marker === 0xeb && latin1(bytes, d, d + 2) === 'JP' &&
                 /jumb|c2pa/.test(latin1(bytes, d, Math.min(d + segLen, d + 64)))) {
        caps.add('provenance:c2pa:jpeg');
        facts.push(fact('meta.text', { key: 'c2pa_jumbf_box', value: `${segLen} bytes` }, 'jpeg.c2pa', 'provenance:c2pa:jpeg', o));
      } else if (marker === 0xe0 && latin1(bytes, d, d + 5) === 'JFIF\0') {
        caps.add('meta:text:jfif');
        if (segLen >= 12 && bytes[d + 12] > 0 && bytes[d + 13] > 0) caps.add('meta:embedded-thumbnail:jfif');
      } else if (marker === 0xfe) {
        caps.add('meta:text:jpeg-comment');
        facts.push(fact('meta.text', { key: 'comment', value: latin1(bytes, d, d + segLen).slice(0, 500) }, 'jpeg.comment', 'meta:text:jpeg-comment', o));
      }
      o += 2 + len;
    }
    if (iccParts.length) {
      caps.add('meta:icc:jpeg');
      const profile = Buffer.concat(iccParts.sort((a, b) => a.seq - b.seq).map(p => Buffer.from(p.data)));
      const icc = iccFacts(profile, 'jpeg.icc', iccParts[0].offset);
      if (icc.length) facts.push(...icc);
      else facts.push(fact('meta.icc', { size: profile.length, segments: iccParts.length }, 'jpeg.icc', 'meta:icc:jpeg', iccParts[0].offset));
    }
    return { caps: [...caps], facts, logicalEnd, truncated };
  },
};

// ---------- webp ----------

export const webp = {
  id: 'webp', formats: ['webp'],
  extract(bytes) {
    const caps = new Set(['structure:chunks:webp']);
    const facts = [];
    let o = 12, logicalEnd = null, truncated = false;
    const riffEnd = 8 + u32le(bytes, 4);
    if (riffEnd <= bytes.length) logicalEnd = riffEnd;
    while (o + 8 <= bytes.length) {
      const type = latin1(bytes, o, o + 4), len = u32le(bytes, o + 4);
      facts.push(fact('structure.chunk', { type, length: len }, 'webp.chunk', 'structure:chunks:webp', o));
      if (o + 8 + len > bytes.length) { truncated = true; break; }
      const d = o + 8;
      if (type === 'VP8X' && len >= 10) {
        caps.add('image:dimensions:webp');
        const flags = bytes[d];
        facts.push(fact('image.dimensions', {
          width: 1 + (bytes[d + 4] + bytes[d + 5] * 256 + bytes[d + 6] * 65536),
          height: 1 + (bytes[d + 7] + bytes[d + 8] * 256 + bytes[d + 9] * 65536),
          alpha: !!(flags & 0x10), animation: !!(flags & 0x02),
        }, 'webp.vp8x', 'image:dimensions:webp', o));
      } else if (type === 'EXIF') {
        const r = exifFacts(bytes.subarray(d, d + len), 'webp.exif', o);
        if (r.facts.length) caps.add('meta:exif:webp');
        for (const c of r.caps) caps.add(c);
        facts.push(...r.facts);
      } else if (type === 'XMP ') {
        caps.add('meta:xmp:webp');
        const xf = xmpFacts(bytes.subarray(d, d + len), 'webp.xmp', o);
        for (const f of xf) caps.add(f.cap);
        facts.push(...xf);
      } else if (type === 'ICCP') {
        caps.add('meta:icc:webp');
        const icc = iccFacts(bytes.subarray(d, d + len), 'webp.icc', o);
        if (icc.length) facts.push(...icc);
        else facts.push(fact('meta.icc', { size: len }, 'webp.icc', 'meta:icc:webp', o));
      }
      o += 8 + len + (len % 2);
    }
    return { caps: [...caps], facts, logicalEnd, truncated };
  },
};

// ---------- tiff ----------

export const tiff = {
  id: 'tiff', formats: ['tiff'],
  extract(bytes) {
    const caps = new Set();
    const r = exifFacts(bytes, 'tiff.exif', 0);
    if (r.facts.length) caps.add('meta:exif:tiff');
    for (const c of r.caps) caps.add(c);
    const facts = [...r.facts];
    const w = facts.find(f => f.value?.key === 'image_width')?.value.value;
    const h = facts.find(f => f.value?.key === 'image_length')?.value.value;
    if (w && h) {
      caps.add('image:dimensions:tiff');
      facts.push(fact('image.dimensions', { width: w, height: h }, 'tiff.ifd0', 'image:dimensions:tiff', 0));
    }
    return { caps: [...caps], facts };
  },
};

// ---------- wav ----------

export const wav = {
  id: 'wav', formats: ['wav'],
  extract(bytes) {
    const caps = new Set(['structure:chunks:wav']);
    const facts = [];
    let o = 12, logicalEnd = null, truncated = false;
    const riffEnd = 8 + u32le(bytes, 4);
    if (riffEnd <= bytes.length) logicalEnd = riffEnd;
    while (o + 8 <= bytes.length) {
      const type = latin1(bytes, o, o + 4), len = u32le(bytes, o + 4);
      facts.push(fact('structure.chunk', { type, length: len }, 'wav.chunk', 'structure:chunks:wav', o));
      if (o + 8 + len > bytes.length) { truncated = true; break; }
      const d = o + 8;
      if (type === 'fmt ' && len >= 16) {
        caps.add('audio:stream:wav');
        const fmt = { format: u16le(bytes, d), channels: u16le(bytes, d + 2), sample_rate: u32le(bytes, d + 4), bits_per_sample: u16le(bytes, d + 14) };
        facts.push(fact('audio.format', fmt, 'wav.fmt', 'audio:stream:wav', o));
      } else if (type === 'LIST' && latin1(bytes, d, d + 4) === 'INFO') {
        let p = d + 4;
        while (p + 8 <= d + len) {
          const key = latin1(bytes, p, p + 4), vlen = u32le(bytes, p + 4);
          if (p + 8 + vlen > d + len) break;
          const val = latin1(bytes, p + 8, p + 8 + vlen).replace(/\0+$/, '');
          caps.add('meta:text:wav-info');
          facts.push(fact('meta.text', { key, value: val.slice(0, 500) }, 'wav.info', 'meta:text:wav-info', p));
          if (key === 'ICRD') { caps.add('meta:timestamp:wav-info'); facts.push(fact('meta.timestamp', val, 'wav.info.ICRD', 'meta:timestamp:wav-info', p)); }
          p += 8 + vlen + (vlen % 2);
        }
      } else if (type === 'bext' && len >= 338) {
        caps.add('meta:text:bext');
        const desc = latin1(bytes, d, d + 256).replace(/\0.*$/, '');
        if (desc) facts.push(fact('meta.text', { key: 'bext_description', value: desc }, 'wav.bext', 'meta:text:bext', o));
        const date = latin1(bytes, d + 320, d + 330), time = latin1(bytes, d + 330, d + 338);
        if (/^\d{4}-\d{2}-\d{2}$/.test(date)) {
          caps.add('meta:timestamp:bext');
          facts.push(fact('meta.timestamp', `${date}T${time}`, 'wav.bext', 'meta:timestamp:bext', o));
        }
      }
      o += 8 + len + (len % 2);
    }
    return { caps: [...caps], facts, logicalEnd, truncated };
  },
};

// ---------- mp3 (id3v2) ----------

export const mp3 = {
  id: 'mp3', formats: ['mp3'],
  extract(bytes) {
    const caps = new Set(['audio:stream:mp3']);
    const facts = [];
    if (latin1(bytes, 0, 3) !== 'ID3') return { caps: [...caps], facts };
    const major = bytes[3];
    const size = (bytes[6] & 0x7f) * 2 ** 21 + (bytes[7] & 0x7f) * 2 ** 14 + (bytes[8] & 0x7f) * 128 + (bytes[9] & 0x7f);
    caps.add('meta:id3:mp3');
    let o = 10;
    const end = Math.min(10 + size, bytes.length);
    while (o + 10 <= end) {
      const id = latin1(bytes, o, o + 4);
      if (!/^[A-Z0-9]{4}$/.test(id)) break;
      const len = major >= 4
        ? (bytes[o + 4] & 0x7f) * 2 ** 21 + (bytes[o + 5] & 0x7f) * 2 ** 14 + (bytes[o + 6] & 0x7f) * 128 + (bytes[o + 7] & 0x7f)
        : u32be(bytes, o + 4);
      if (len <= 0 || o + 10 + len > end) break;
      const d = o + 10;
      if (id.startsWith('T') && len > 1) {
        const enc = bytes[d];
        const raw = bytes.subarray(d + 1, d + len);
        const val = (enc === 1 || enc === 2
          ? Buffer.from(raw).toString('utf16le')
          : enc === 3 ? Buffer.from(raw).toString('utf8') : latin1(bytes, d + 1, d + len)
        ).replace(/\0+$/, '').trim();
        if (val) {
          caps.add('meta:text:id3');
          facts.push(fact('meta.text', { key: id, value: val.slice(0, 500) }, `mp3.id3.${id}`, 'meta:text:id3', o));
          if (['TDRC', 'TDOR', 'TYER', 'TDAT'].includes(id)) {
            caps.add('meta:timestamp:id3');
            facts.push(fact('meta.timestamp', val.slice(0, 32), `mp3.id3.${id}`, 'meta:timestamp:id3', o));
          }
        }
      } else if (id === 'APIC') {
        caps.add('meta:embedded-image:id3');
        facts.push(fact('meta.text', { key: 'APIC', value: `${len} bytes embedded picture` }, 'mp3.id3.APIC', 'meta:embedded-image:id3', o));
      } else if (id === 'COMM' && len > 5) {
        caps.add('meta:text:id3');
        facts.push(fact('meta.text', { key: 'COMM', value: latin1(bytes, d + 4, d + len).replace(/\0+/g, ' ').trim().slice(0, 500) }, 'mp3.id3.COMM', 'meta:text:id3', o));
      }
      o += 10 + len;
    }
    return { caps: [...caps], facts };
  },
};

// ---------- pdf ----------

export const pdf = {
  id: 'pdf', formats: ['pdf'],
  extract(bytes) {
    const caps = new Set(['structure:objects:pdf']);
    const facts = [];
    const text = latin1(bytes, 0, bytes.length);
    const vm = /%PDF-(\d+\.\d+)/.exec(text.slice(0, 1024));
    if (vm) facts.push(fact('meta.text', { key: 'pdf_version', value: vm[1] }, 'pdf.header', 'structure:objects:pdf', vm.index));
    facts.push(fact('meta.number', (text.match(/\d+ \d+ obj\b/g) ?? []).length, 'pdf.object-count', 'structure:objects:pdf'));
    // info dictionary fields, wherever they sit (uncompressed case)
    for (const key of ['Title', 'Author', 'Creator', 'Producer', 'Subject', 'Keywords']) {
      const m = new RegExp(`/${key}\\s*\\(([^)]{0,500})\\)`).exec(text);
      if (m) { caps.add('meta:text:pdf-info'); facts.push(fact('meta.text', { key: key.toLowerCase(), value: m[1] }, 'pdf.info', 'meta:text:pdf-info', m.index)); }
    }
    for (const key of ['CreationDate', 'ModDate']) {
      const m = new RegExp(`/${key}\\s*\\(D:(\\d{4})(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})`).exec(text);
      if (m) {
        caps.add('meta:timestamp:pdf-info');
        facts.push(fact('meta.timestamp', `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}`, `pdf.info.${key}`, 'meta:timestamp:pdf-info', m.index));
      }
    }
    if (/\/Encrypt\b/.test(text)) { caps.add('structure:encrypted:pdf'); facts.push(fact('meta.text', { key: 'encrypted', value: 'true' }, 'pdf.trailer', 'structure:encrypted:pdf')); }
    if (/\/JavaScript\b|\/JS\b/.test(text)) { caps.add('structure:javascript:pdf'); facts.push(fact('meta.text', { key: 'javascript', value: 'present' }, 'pdf.objects', 'structure:javascript:pdf')); }
    if (/\/EmbeddedFile\b/.test(text)) caps.add('container:embedded-files:pdf');
    // xmp metadata packet
    const xmp = /<x:xmpmeta[\s\S]{0,20000}?<\/x:xmpmeta>/.exec(text);
    if (xmp) {
      caps.add('meta:xmp:pdf');
      for (const m of xmp[0].matchAll(/(?:CreateDate|ModifyDate|MetadataDate)["'>\s]*([0-9T:+-]{10,32})/g)) {
        caps.add('meta:timestamp:xmp');
        facts.push(fact('meta.timestamp', m[1], 'pdf.xmp', 'meta:timestamp:xmp', xmp.index));
      }
    }
    const eof = text.lastIndexOf('%%EOF');
    return { caps: [...caps], facts, logicalEnd: eof >= 0 ? eof + 5 : null, truncated: eof < 0 };
  },
};

// ---------- zip ----------

function dosTime(date, time) {
  const y = 1980 + (date >> 9), mo = (date >> 5) & 0xf, d = date & 0x1f;
  const h = time >> 11, mi = (time >> 5) & 0x3f, s = (time & 0x1f) * 2;
  if (!mo || !d) return null;
  const p = n => String(n).padStart(2, '0');
  return `${y}-${p(mo)}-${p(d)}T${p(h)}:${p(mi)}:${p(s)}`;
}

export const zip = {
  id: 'zip', formats: ['zip'],
  extract(bytes) {
    const caps = new Set(['container:entries:zip']);
    const facts = [];
    // end of central directory: scan back over max comment size
    let eocd = -1;
    for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 65536); i--) {
      if (u32le(bytes, i) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return { caps: [...caps], facts, truncated: true };
    const count = u16le(bytes, eocd + 10);
    const cdOffset = u32le(bytes, eocd + 16);
    const commentLen = u16le(bytes, eocd + 20);
    if (commentLen > 0) {
      caps.add('meta:text:zip-comment');
      facts.push(fact('meta.text', { key: 'archive_comment', value: latin1(bytes, eocd + 22, eocd + 22 + commentLen).slice(0, 500) }, 'zip.comment', 'meta:text:zip-comment', eocd));
    }
    let o = cdOffset, seen = 0;
    const entries = [];
    while (o + 46 <= bytes.length && u32le(bytes, o) === 0x02014b50 && seen < 1000) {
      const method = u16le(bytes, o + 10);
      const mtime = dosTime(u16le(bytes, o + 14), u16le(bytes, o + 12));
      const compSize = u32le(bytes, o + 20), rawSize = u32le(bytes, o + 24);
      const nameLen = u16le(bytes, o + 28), extraLen = u16le(bytes, o + 30), cLen = u16le(bytes, o + 32);
      const name = utf8(bytes, o + 46, o + 46 + nameLen);
      const ZIP_METHODS = { 0: 'store', 8: 'deflate', 9: 'deflate64', 12: 'bzip2', 14: 'lzma', 93: 'zstd', 95: 'xz', 98: 'ppmd' };
      facts.push(fact('structure.entry', { name, method: ZIP_METHODS[method] ?? `method ${method}`, compressed_size: compSize, size: rawSize, modified: mtime }, 'zip.central-directory', 'container:entries:zip', o));
      if (mtime) { caps.add('meta:timestamp:zip-entry'); facts.push(fact('meta.timestamp', mtime, `zip.entry.${name}`, 'meta:timestamp:zip-entry', o)); }
      if (method !== 0 && method !== 8) caps.add('container:unusual-compression:zip');
      // entry bytes for recursive digging, when we can get them
      if (!name.endsWith('/') && rawSize <= 32 * 1024 * 1024) {
        try {
          const lh = u32le(bytes, o + 42);
          if (u32le(bytes, lh) === 0x04034b50) {
            const dataStart = lh + 30 + u16le(bytes, lh + 26) + u16le(bytes, lh + 28);
            const comp = bytes.subarray(dataStart, dataStart + compSize);
            const data = method === 0 ? Buffer.from(comp)
              : method === 8 ? inflateRawSync(comp, { maxOutputLength: 32 * 1024 * 1024 })
              : null;
            if (data) entries.push({ name, size: rawSize, bytes: data });
            else entries.push({ name, size: rawSize, reason: `compression method ${method} not expanded` });
          }
        } catch (err) {
          entries.push({ name, size: rawSize, reason: `inflate failed: ${err.message}` });
        }
      }
      o += 46 + nameLen + extraLen + cLen;
      seen++;
    }
    facts.push(fact('meta.number', { key: 'entry_count', value: count }, 'zip.entry-count', 'container:entries:zip', eocd));
    return { caps: [...caps], facts, entries, logicalEnd: eocd + 22 + commentLen, truncated: seen < count };
  },
};


// ---------- rar (incl .rsn spc sets) ----------

const RAR_METHODS = { 0x30: 'store', 0x31: 'fastest', 0x32: 'fast', 0x33: 'normal', 0x34: 'good', 0x35: 'best' };

function rar4(bytes, caps, facts, entryBytes) {
  let o = 7, entries = 0, solid = false;
  while (o + 7 <= bytes.length && entries < 2000) {
    const type = bytes[o + 2], flags = u16le(bytes, o + 3), headSize = u16le(bytes, o + 5);
    if (headSize < 7) break;
    const addSize = flags & 0x8000 ? u32le(bytes, o + 7) : 0;
    if (type === 0x73) { // main header
      solid = !!(flags & 0x0008);
      if (solid) caps.add('container:solid:rar');
    } else if (type === 0x74) { // file header
      let p = o + 7;
      const packSize = u32le(bytes, p); p += 4;
      const unpSize = u32le(bytes, p); p += 4;
      p += 1; // host os
      p += 4; // file crc
      const ftime = u32le(bytes, p); p += 4;
      p += 1; // unp ver
      const method = bytes[p]; p += 1;
      const nameSize = u16le(bytes, p); p += 2;
      p += 4; // attr
      let hiPack = 0, hiUnp = 0;
      if (flags & 0x0100) { hiPack = u32le(bytes, p); hiUnp = u32le(bytes, p + 4); p += 8; }
      const name = latin1(bytes, p, Math.min(p + nameSize, o + headSize)).split('\0')[0];
      const mtime = dosTime(ftime & 0xffff, ftime >>> 16);
      facts.push(fact('structure.entry', {
        name, method: RAR_METHODS[method] ?? method,
        compressed_size: packSize + hiPack * 2 ** 32, size: unpSize + hiUnp * 2 ** 32,
        modified: mtime, directory: !!(flags & 0xe000) && (flags >> 13) === 7,
      }, 'rar.file-header', 'container:entries:rar', o));
      if (mtime) { caps.add('meta:timestamp:rar-entry'); facts.push(fact('meta.timestamp', mtime, `rar.entry.${name}`, 'meta:timestamp:rar-entry', o)); }
      if (method === 0x30 && !(flags & 0xe000 && (flags >> 13) === 7)) {
        entryBytes.push({ name, size: unpSize, bytes: Buffer.from(bytes.subarray(o + headSize, o + headSize + packSize)) });
      } else if (!(flags & 0xe000 && (flags >> 13) === 7)) {
        entryBytes.push({ name, size: unpSize, reason: 'rar-compressed entry not expanded (no rar decoder yet)' });
      }
      entries++;
    } else if (type === 0x7b) { // end of archive
      o += headSize + addSize;
      break;
    }
    o += headSize + addSize;
  }
  facts.push(fact('meta.number', { key: 'entry_count', value: entries }, 'rar.entry-count', 'container:entries:rar', 0));
  facts.push(fact('meta.text', { key: 'rar_version', value: '4.x' }, 'rar.signature', 'container:entries:rar', 0));
  if (solid) facts.push(fact('meta.text', { key: 'solid_archive', value: 'yes' }, 'rar.main-header', 'container:solid:rar', 0));
  return o;
}

function rar5(bytes, caps, facts, entryBytes) {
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
  let o = 8, entries = 0;
  while (o + 5 <= bytes.length && entries < 2000) {
    let p = o + 4; // header crc
    let headSize; [headSize, p] = vint(p);
    const headStart = p;
    let type, headFlags;
    [type, p] = vint(p);
    [headFlags, p] = vint(p);
    let extraSize = 0, dataSize = 0;
    if (headFlags & 1) [extraSize, p] = vint(p);
    if (headFlags & 2) [dataSize, p] = vint(p);
    if (type === 1) { // main
      let archiveFlags; [archiveFlags, p] = vint(p);
      if (archiveFlags & 1) {
        caps.add('container:solid:rar');
        facts.push(fact('meta.text', { key: 'solid_archive', value: 'yes' }, 'rar.main-header', 'container:solid:rar', o));
      }
    } else if (type === 2 || type === 3) { // file / service
      let fileFlags, unpSize, attrs;
      [fileFlags, p] = vint(p);
      [unpSize, p] = vint(p);
      [attrs, p] = vint(p);
      let mtime = null;
      if (fileFlags & 2) { mtime = new Date(u32le(bytes, p) * 1000).toISOString(); p += 4; }
      if (fileFlags & 4) p += 4; // data crc
      let compInfo; [compInfo, p] = vint(p);
      let hostOs; [hostOs, p] = vint(p);
      let nameLen; [nameLen, p] = vint(p);
      const name = utf8(bytes, p, p + nameLen);
      const method = (compInfo >> 7) & 7;
      facts.push(fact('structure.entry', {
        name, method: method === 0 ? 'store' : `rar5-level-${method}`,
        compressed_size: dataSize, size: unpSize, modified: mtime,
        directory: !!(fileFlags & 1),
      }, 'rar.file-header', 'container:entries:rar', o));
      if (mtime) { caps.add('meta:timestamp:rar-entry'); facts.push(fact('meta.timestamp', mtime, `rar.entry.${name}`, 'meta:timestamp:rar-entry', o)); }
      if (method === 0x30 && !(flags & 0xe000 && (flags >> 13) === 7)) {
        entryBytes.push({ name, size: unpSize, bytes: Buffer.from(bytes.subarray(o + headSize, o + headSize + packSize)) });
      } else if (!(flags & 0xe000 && (flags >> 13) === 7)) {
        entryBytes.push({ name, size: unpSize, reason: 'rar-compressed entry not expanded (no rar decoder yet)' });
      }
      entries++;
    }
    o = headStart + headSize + dataSize;
    if (type === 5) break; // end header
  }
  facts.push(fact('meta.number', { key: 'entry_count', value: entries }, 'rar.entry-count', 'container:entries:rar', 0));
  facts.push(fact('meta.text', { key: 'rar_version', value: '5.x' }, 'rar.signature', 'container:entries:rar', 0));
  return o;
}

export const rar = {
  id: 'rar', formats: ['rar'],
  extract(bytes) {
    const caps = new Set(['container:entries:rar']);
    const facts = [];
    const is5 = bytes.length > 7 && bytes[6] === 1 && bytes[7] === 0;
    const entries = [];
    const end = is5 ? rar5(bytes, caps, facts, entries) : rar4(bytes, caps, facts, entries);
    // .rsn convention: a rar whose entries are .spc tracks
    const entryFacts = facts.filter(f => f.kind === 'structure.entry');
    if (entryFacts.length && entryFacts.every(f => /\.spc$/i.test(f.value.name) || f.value.directory)) {
      caps.add('container:spc-set:rar');
      facts.push(fact('meta.text', { key: 'archive_kind', value: 'spc set (.rsn convention)' }, 'rar.entries', 'container:spc-set:rar', 0));
    }
    return { caps: [...caps], facts, entries, logicalEnd: Math.min(end, bytes.length) };
  },
};

// ---------- chiptune headers ----------

const trimField = (bytes, a, b) => latin1(bytes, a, b).replace(/\0.*$/s, '').trim();

export const spc = {
  id: 'spc', formats: ['spc'],
  extract(bytes) {
    const caps = new Set(), facts = [];
    const fields = [
      ['song_title', 0x2e, 0x4e], ['game_title', 0x4e, 0x6e], ['dumper', 0x6e, 0x7e],
      ['comments', 0x7e, 0x9e], ['date_dumped', 0x9e, 0xa9], ['artist', 0xb1, 0xd1],
    ];
    for (const [key, a, b] of fields) {
      const v = trimField(bytes, a, b);
      if (v && /^[\x20-\x7e]+$/.test(v)) {
        caps.add('meta:text:spc-id666');
        facts.push(fact('meta.text', { key, value: v }, `spc.id666.${key}`, 'meta:text:spc-id666', a));
      }
    }
    const secs = trimField(bytes, 0xa9, 0xac), fade = trimField(bytes, 0xac, 0xb1);
    if (/^\d+$/.test(secs)) facts.push(fact('meta.number', { key: 'play_length_seconds', value: +secs }, 'spc.id666.length', 'meta:number:spc-id666', 0xa9));
    if (/^\d+$/.test(fade)) facts.push(fact('meta.number', { key: 'fade_ms', value: +fade }, 'spc.id666.fade', 'meta:number:spc-id666', 0xac));
    if (facts.some(f => f.cap === 'meta:number:spc-id666')) caps.add('meta:number:spc-id666');
    return { caps: [...caps], facts };
  },
};

export const nsf = {
  id: 'nsf', formats: ['nsf'],
  extract(bytes) {
    const caps = new Set(['audio:tracks:nsf']), facts = [];
    facts.push(fact('meta.number', { key: 'songs', value: bytes[6] }, 'nsf.header.songs', 'audio:tracks:nsf', 6));
    facts.push(fact('meta.number', { key: 'starting_song', value: bytes[7] }, 'nsf.header.start', 'audio:tracks:nsf', 7));
    for (const [key, a] of [['title', 14], ['artist', 46], ['copyright', 78]]) {
      const v = trimField(bytes, a, a + 32);
      if (v) { caps.add('meta:text:nsf'); facts.push(fact('meta.text', { key, value: v }, `nsf.header.${key}`, 'meta:text:nsf', a)); }
    }
    const chips = [];
    if (bytes[123] & 1) chips.push('VRC6');
    if (bytes[123] & 2) chips.push('VRC7');
    if (bytes[123] & 4) chips.push('FDS');
    if (bytes[123] & 8) chips.push('MMC5');
    if (bytes[123] & 16) chips.push('Namco 163');
    if (bytes[123] & 32) chips.push('Sunsoft 5B');
    if (chips.length) { caps.add('audio:expansion-chips:nsf'); facts.push(fact('meta.text', { key: 'expansion_chips', value: chips.join(', ') }, 'nsf.header.chips', 'audio:expansion-chips:nsf', 123)); }
    return { caps: [...caps], facts };
  },
};

export const gbs = {
  id: 'gbs', formats: ['gbs'],
  extract(bytes) {
    const caps = new Set(['audio:tracks:gbs']), facts = [];
    facts.push(fact('meta.number', { key: 'songs', value: bytes[4] }, 'gbs.header.songs', 'audio:tracks:gbs', 4));
    facts.push(fact('meta.number', { key: 'starting_song', value: bytes[5] }, 'gbs.header.start', 'audio:tracks:gbs', 5));
    for (const [key, a] of [['title', 16], ['author', 48], ['copyright', 80]]) {
      const v = trimField(bytes, a, a + 32);
      if (v) { caps.add('meta:text:gbs'); facts.push(fact('meta.text', { key, value: v }, `gbs.header.${key}`, 'meta:text:gbs', a)); }
    }
    return { caps: [...caps], facts };
  },
};

export const sid = {
  id: 'sid', formats: ['sid'],
  extract(bytes) {
    const caps = new Set(['audio:tracks:sid']), facts = [];
    const kind = latin1(bytes, 0, 4);
    facts.push(fact('meta.text', { key: 'sid_kind', value: kind }, 'sid.header.kind', 'audio:tracks:sid', 0));
    facts.push(fact('meta.number', { key: 'version', value: u16be(bytes, 4) }, 'sid.header.version', 'audio:tracks:sid', 4));
    facts.push(fact('meta.number', { key: 'songs', value: u16be(bytes, 14) }, 'sid.header.songs', 'audio:tracks:sid', 14));
    facts.push(fact('meta.number', { key: 'starting_song', value: u16be(bytes, 16) }, 'sid.header.start', 'audio:tracks:sid', 16));
    for (const [key, a] of [['title', 22], ['author', 54], ['released', 86]]) {
      const v = trimField(bytes, a, a + 32);
      if (v) { caps.add('meta:text:sid'); facts.push(fact('meta.text', { key, value: v }, `sid.header.${key}`, 'meta:text:sid', a)); }
    }
    return { caps: [...caps], facts };
  },
};

export const vgm = {
  id: 'vgm', formats: ['vgm'],
  extract(bytes) {
    const caps = new Set(['audio:stream:vgm']), facts = [];
    const ver = u32le(bytes, 8);
    facts.push(fact('meta.text', { key: 'vgm_version', value: `${(ver >> 8) & 0xff}.${(ver & 0xff).toString(16).padStart(2, '0')}` }, 'vgm.header.version', 'audio:stream:vgm', 8));
    const samples = u32le(bytes, 0x18);
    if (samples) facts.push(fact('meta.number', { key: 'length_seconds', value: Math.round(samples / 441) / 100 }, 'vgm.header.length', 'audio:stream:vgm', 0x18));
    // chip clocks: nonzero = that chip is driven by this stream
    const CHIPS = [[0x0c,'SN76489'],[0x10,'YM2413'],[0x2c,'YM2612'],[0x30,'YM2151'],[0x38,'Sega PCM'],[0x40,'RF5C68'],[0x44,'YM2203'],[0x48,'YM2608'],[0x4c,'YM2610'],[0x50,'YM3812'],[0x54,'YM3526'],[0x58,'Y8950'],[0x5c,'YMF262'],[0x60,'YMF278B'],[0x64,'YMF271'],[0x68,'YMZ280B'],[0x6c,'RF5C164'],[0x70,'PWM'],[0x74,'AY8910'],[0x80,'Game Boy DMG'],[0x84,'NES APU'],[0x88,'MultiPCM'],[0x8c,'uPD7759'],[0x90,'OKIM6258'],[0x94,'OKIM6295'],[0x98,'K051649'],[0x9c,'K054539'],[0xa0,'HuC6280'],[0xa4,'C140'],[0xa8,'K053260'],[0xac,'Pokey'],[0xb0,'QSound'],[0xb4,'SCSP']];
    const dataOff = u32le(bytes, 0x34) ? 0x34 + u32le(bytes, 0x34) : 0x40;
    const chips = CHIPS.filter(([off]) => off + 4 <= Math.max(dataOff, 0x40) && (u32le(bytes, off) & 0x3fffffff) > 0)
      .map(([off, name]) => `${name} @ ${(u32le(bytes, off) & 0x3fffffff) / 1e6}mhz`);
    if (chips.length) {
      caps.add('audio:chips:vgm');
      facts.push(fact('meta.text', { key: 'chips', value: chips.join(', ') }, 'vgm.header.chip-clocks', 'audio:chips:vgm', 0x0c));
    }
    const gd3rel = u32le(bytes, 0x14);
    if (gd3rel) {
      const g = 0x14 + gd3rel;
      if (latin1(bytes, g, g + 4) === 'Gd3 ') {
        caps.add('meta:text:vgm-gd3');
        let p = g + 12;
        const keys = ['title', 'title_jp', 'game', 'game_jp', 'system', 'system_jp', 'author', 'author_jp', 'date', 'creator', 'notes'];
        for (const key of keys) {
          let s = '';
          while (p + 1 < bytes.length && (bytes[p] || bytes[p + 1])) {
            s += String.fromCharCode(bytes[p] | (bytes[p + 1] << 8));
            p += 2;
          }
          p += 2;
          if (s.trim()) facts.push(fact('meta.text', { key, value: s.trim() }, `vgm.gd3.${key}`, 'meta:text:vgm-gd3', g));
        }
      }
    }
    return { caps: [...caps], facts };
  },
};

export const midi = {
  id: 'midi', formats: ['midi'],
  extract(bytes) {
    const caps = new Set(['audio:tracks:midi']), facts = [];
    facts.push(fact('meta.number', { key: 'format', value: u16be(bytes, 8) }, 'midi.header.format', 'audio:tracks:midi', 8));
    facts.push(fact('meta.number', { key: 'tracks', value: u16be(bytes, 10) }, 'midi.header.tracks', 'audio:tracks:midi', 10));
    const div = u16be(bytes, 12);
    facts.push(fact('meta.number', { key: 'division', value: div }, 'midi.header.division', 'audio:tracks:midi', 12));
    return { caps: [...caps], facts };
  },
};

export const PLUGINS = [png, jpeg, webp, tiff, wav, mp3, pdf, zip, rar, spc, nsf, gbs, sid, vgm, midi];
