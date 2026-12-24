// filetype plugins: extractor + capability advertisement from observation.
// a plugin only advertises a cap when this file actually has the thing.
// no external binaries; node builtins only (crypto, zlib).

import { createHash } from 'node:crypto';
import { inflateSync } from 'node:zlib';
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
  extract(bytes) {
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
    while (o + 46 <= bytes.length && u32le(bytes, o) === 0x02014b50 && seen < 1000) {
      const method = u16le(bytes, o + 10);
      const mtime = dosTime(u16le(bytes, o + 14), u16le(bytes, o + 12));
      const compSize = u32le(bytes, o + 20), rawSize = u32le(bytes, o + 24);
      const nameLen = u16le(bytes, o + 28), extraLen = u16le(bytes, o + 30), cLen = u16le(bytes, o + 32);
      const name = utf8(bytes, o + 46, o + 46 + nameLen);
      facts.push(fact('structure.entry', { name, method, compressed_size: compSize, size: rawSize, modified: mtime }, 'zip.central-directory', 'container:entries:zip', o));
      if (mtime) { caps.add('meta:timestamp:zip-entry'); facts.push(fact('meta.timestamp', mtime, `zip.entry.${name}`, 'meta:timestamp:zip-entry', o)); }
      if (method !== 0 && method !== 8) caps.add('container:unusual-compression:zip');
      o += 46 + nameLen + extraLen + cLen;
      seen++;
    }
    facts.push(fact('meta.number', count, 'zip.entry-count', 'container:entries:zip', eocd));
    return { caps: [...caps], facts, logicalEnd: eocd + 22 + commentLen, truncated: seen < count };
  },
};

export const PLUGINS = [png, jpeg, webp, tiff, wav, mp3, pdf, zip];
