// exif/tiff parser: the image-metadata core.
// one parser for every container that carries a tiff structure:
// jpeg APP1, png eXIf, webp EXIF, tiff itself. walks IFD0, the exif
// sub-ifd, the gps sub-ifd, interop, and IFD1 (thumbnail).
// hostile input degrades to partial facts, never a throw.

const TYPE_SIZES = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4 };

const IFD0_TAGS = {
  0x0100: 'image_width', 0x0101: 'image_length', 0x0102: 'bits_per_sample',
  0x0103: 'compression', 0x0106: 'photometric_interpretation',
  0x010e: 'image_description', 0x010f: 'make', 0x0110: 'model',
  0x0112: 'orientation', 0x011a: 'x_resolution', 0x011b: 'y_resolution',
  0x0128: 'resolution_unit', 0x0131: 'software', 0x0132: 'datetime',
  0x013b: 'artist', 0x013e: 'white_point', 0x013f: 'primary_chromaticities',
  0x0211: 'ycbcr_coefficients', 0x0213: 'ycbcr_positioning',
  0x0214: 'reference_black_white', 0x02bc: 'xml_packet',
  0x8298: 'copyright', 0x8769: '@exif_ifd', 0x8825: '@gps_ifd',
  0x9c9b: 'xp_title', 0x9c9c: 'xp_comment', 0x9c9d: 'xp_author',
  0x9c9e: 'xp_keywords', 0x9c9f: 'xp_subject',
};
const EXIF_TAGS = {
  0x829a: 'exposure_time', 0x829d: 'f_number', 0x8822: 'exposure_program',
  0x8827: 'iso_speed', 0x8830: 'sensitivity_type',
  0x9000: 'exif_version', 0x9003: 'datetime_original', 0x9004: 'datetime_digitized',
  0x9101: 'components_configuration', 0x9102: 'compressed_bits_per_pixel',
  0x9201: 'shutter_speed_value', 0x9202: 'aperture_value',
  0x9203: 'brightness_value', 0x9204: 'exposure_bias_value',
  0x9205: 'max_aperture_value', 0x9206: 'subject_distance',
  0x9207: 'metering_mode', 0x9208: 'light_source', 0x9209: 'flash',
  0x920a: 'focal_length', 0x9214: 'subject_area', 0x927c: 'maker_note',
  0x9286: 'user_comment', 0x9290: 'subsec_time', 0x9291: 'subsec_time_original',
  0x9292: 'subsec_time_digitized', 0xa000: 'flashpix_version',
  0xa001: 'color_space', 0xa002: 'pixel_x_dimension', 0xa003: 'pixel_y_dimension',
  0xa004: 'related_sound_file', 0xa005: '@interop_ifd',
  0xa20b: 'flash_energy', 0xa20e: 'focal_plane_x_resolution',
  0xa20f: 'focal_plane_y_resolution', 0xa210: 'focal_plane_resolution_unit',
  0xa214: 'subject_location', 0xa215: 'exposure_index',
  0xa217: 'sensing_method', 0xa300: 'file_source', 0xa301: 'scene_type',
  0xa302: 'cfa_pattern', 0xa401: 'custom_rendered', 0xa402: 'exposure_mode',
  0xa403: 'white_balance', 0xa404: 'digital_zoom_ratio',
  0xa405: 'focal_length_35mm', 0xa406: 'scene_capture_type',
  0xa407: 'gain_control', 0xa408: 'contrast', 0xa409: 'saturation',
  0xa40a: 'sharpness', 0xa40c: 'subject_distance_range',
  0xa420: 'image_unique_id', 0xa430: 'camera_owner_name',
  0xa431: 'body_serial_number', 0xa432: 'lens_specification',
  0xa433: 'lens_make', 0xa434: 'lens_model', 0xa435: 'lens_serial_number',
  0x9010: 'offset_time', 0x9011: 'offset_time_original', 0x9012: 'offset_time_digitized',
};
const GPS_TAGS = {
  0x0000: 'gps_version', 0x0001: 'gps_latitude_ref', 0x0002: 'gps_latitude',
  0x0003: 'gps_longitude_ref', 0x0004: 'gps_longitude',
  0x0005: 'gps_altitude_ref', 0x0006: 'gps_altitude',
  0x0007: 'gps_timestamp', 0x0008: 'gps_satellites', 0x0009: 'gps_status',
  0x000a: 'gps_measure_mode', 0x000b: 'gps_dop', 0x000c: 'gps_speed_ref',
  0x000d: 'gps_speed', 0x000e: 'gps_track_ref', 0x000f: 'gps_track',
  0x0010: 'gps_img_direction_ref', 0x0011: 'gps_img_direction',
  0x0012: 'gps_map_datum', 0x001d: 'gps_datestamp',
};
const INTEROP_TAGS = { 0x0001: 'interop_index', 0x0002: 'interop_version' };

const DATETIME_TAGS = new Set(['datetime', 'datetime_original', 'datetime_digitized']);
const XP_TAGS = new Set(['xp_title', 'xp_comment', 'xp_author', 'xp_keywords', 'xp_subject']);

// returns [{section, tag, name, value}] — value is string | number | number[] | {bytes:n}
export function parseTiff(tiff) {
  const out = [];
  if (!tiff || tiff.length < 8) return out;
  const le = tiff[0] === 0x49 && tiff[1] === 0x49;
  const be = tiff[0] === 0x4d && tiff[1] === 0x4d;
  if (!le && !be) return out;
  const u16 = o => le ? tiff[o] + tiff[o + 1] * 256 : tiff[o] * 256 + tiff[o + 1];
  const i16 = o => { const v = u16(o); return v > 32767 ? v - 65536 : v; };
  const u32 = o => le
    ? (tiff[o] + tiff[o + 1] * 256 + tiff[o + 2] * 2 ** 16 + tiff[o + 3] * 2 ** 24) >>> 0
    : (tiff[o] * 2 ** 24 + tiff[o + 1] * 2 ** 16 + tiff[o + 2] * 256 + tiff[o + 3]) >>> 0;
  const i32 = o => u32(o) | 0;
  if (u16(2) !== 42) return out;

  const readValue = (type, count, vo) => {
    const size = (TYPE_SIZES[type] ?? 1) * count;
    if (vo + size > tiff.length) return undefined;
    switch (type) {
      case 2: // ascii
        return Buffer.from(tiff.subarray(vo, vo + count)).toString('latin1').replace(/\0+$/, '').trim();
      case 1: case 6: case 7: { // byte / sbyte / undefined
        if (count > 64) return { bytes: count };
        const vals = [...tiff.subarray(vo, vo + count)];
        // version fields are ascii digits in undefined clothing
        if (vals.every(v => v >= 0x20 && v < 0x7f)) return String.fromCharCode(...vals);
        return count === 1 ? vals[0] : vals;
      }
      case 3: case 8: { // short / sshort
        const vals = Array.from({ length: count }, (_, i) => type === 3 ? u16(vo + i * 2) : i16(vo + i * 2));
        return count === 1 ? vals[0] : vals;
      }
      case 4: case 9: case 13: {
        const vals = Array.from({ length: count }, (_, i) => type === 9 ? i32(vo + i * 4) : u32(vo + i * 4));
        return count === 1 ? vals[0] : vals;
      }
      case 5: case 10: { // rational / srational
        const vals = Array.from({ length: count }, (_, i) => {
          const n = type === 5 ? u32(vo + i * 8) : i32(vo + i * 8);
          const d = type === 5 ? u32(vo + i * 8 + 4) : i32(vo + i * 8 + 4);
          return d === 0 ? 0 : Math.round((n / d) * 1e6) / 1e6;
        });
        return count === 1 ? vals[0] : vals;
      }
      case 11: case 12: {
        const buf = Buffer.from(tiff.subarray(vo, vo + size));
        const vals = Array.from({ length: count }, (_, i) =>
          type === 11 ? buf.readFloatLE ? (le ? buf.readFloatLE(i * 4) : buf.readFloatBE(i * 4)) : 0
                      : (le ? buf.readDoubleLE(i * 8) : buf.readDoubleBE(i * 8)));
        return count === 1 ? vals[0] : vals;
      }
      default: return undefined;
    }
  };

  const walk = (offset, section, dict, depth) => {
    if (depth > 4 || offset + 2 > tiff.length || offset < 0) return 0;
    const n = u16(offset);
    if (n > 512) return 0;
    for (let i = 0; i < n; i++) {
      const e = offset + 2 + i * 12;
      if (e + 12 > tiff.length) return 0;
      const tag = u16(e), type = u16(e + 2), count = u32(e + 4);
      const size = (TYPE_SIZES[type] ?? 1) * count;
      const vo = size <= 4 ? e + 8 : u32(e + 8);
      const name = dict[tag];
      if (name === '@exif_ifd') { walk(u32(e + 8), 'exif', EXIF_TAGS, depth + 1); continue; }
      if (name === '@gps_ifd') { walk(u32(e + 8), 'gps', GPS_TAGS, depth + 1); continue; }
      if (name === '@interop_ifd') { walk(u32(e + 8), 'interop', INTEROP_TAGS, depth + 1); continue; }
      if (!name) continue;
      if (name === 'maker_note' || name === 'xml_packet' || name === 'cfa_pattern') {
        out.push({ section, tag, name, value: { bytes: size } });
        continue;
      }
      let value = readValue(type, count, vo);
      if (value === undefined || value === '') continue;
      if (XP_TAGS.has(name) && value?.bytes) {
        // xp tags are utf-16le byte strings
        value = Buffer.from(tiff.subarray(vo, vo + Math.min(size, 1024))).toString('utf16le').replace(/\0+$/, '').trim();
        if (!value) continue;
      }
      if (name === 'user_comment') {
        if (Array.isArray(value)) value = String.fromCharCode(...value);
        if (value?.bytes) value = Buffer.from(tiff.subarray(vo, vo + Math.min(size, 1024))).toString('latin1');
        if (typeof value === 'string') {
          value = value.replace(/^(ASCII|UNICODE|JIS)\0+/, '').replace(/\0+$/, '').trim();
        }
        if (!value) continue;
      }
      out.push({ section, tag, name, value });
    }
    const nextAt = offset + 2 + n * 12;
    return nextAt + 4 <= tiff.length ? u32(nextAt) : 0;
  };

  try {
    const ifd1 = walk(u32(4), 'ifd0', IFD0_TAGS, 0);
    if (ifd1) walk(ifd1, 'ifd1', IFD0_TAGS, 0);
  } catch { /* partial facts stand */ }
  return out;
}

const dmsToDecimal = (dms, ref) => {
  if (!Array.isArray(dms) || dms.length < 3) return null;
  let v = dms[0] + dms[1] / 60 + dms[2] / 3600;
  if (ref === 'S' || ref === 'W') v = -v;
  return Math.round(v * 1e7) / 1e7;
};

// tiff entries -> diglet facts + caps. source names the container, e.g. 'jpeg.exif'.
export function exifFacts(tiff, source, baseOffset = 0) {
  const entries = parseTiff(tiff);
  const facts = [];
  const caps = new Set();
  if (!entries.length) return { facts, caps: [] };
  const fact = (kind, value, src, cap) => ({ kind, value, source: src, cap, offset: baseOffset });
  const byName = Object.fromEntries(entries.map(e => [e.name, e.value]));

  for (const e of entries) {
    const src = `${source}.${e.name}`;
    if (DATETIME_TAGS.has(e.name) && typeof e.value === 'string') {
      caps.add('meta:timestamp:exif');
      const offset = byName['offset_time' + (e.name === 'datetime' ? '' : e.name.replace('datetime', ''))] ?? '';
      facts.push(fact('meta.timestamp',
        e.value.replace(/^(\d{4}):(\d{2}):(\d{2}) /, '$1-$2-$3T') + offset,
        src, 'meta:timestamp:exif'));
    } else if (typeof e.value === 'string') {
      caps.add('meta:text:exif');
      facts.push(fact('meta.text', { key: e.name, value: e.value.slice(0, 500) }, src, 'meta:text:exif'));
    } else {
      caps.add('meta:number:exif');
      facts.push(fact('meta.number', { key: e.name, value: e.value }, src, 'meta:number:exif'));
    }
  }
  if (byName.make || byName.model || byName.lens_model) caps.add('meta:camera:exif');
  if (byName.maker_note) caps.add('meta:maker-note:exif');

  const lat = dmsToDecimal(byName.gps_latitude, byName.gps_latitude_ref);
  const lon = dmsToDecimal(byName.gps_longitude, byName.gps_longitude_ref);
  if (lat !== null && lon !== null) {
    caps.add('meta:gps:exif');
    facts.push(fact('meta.gps', {
      latitude: lat, longitude: lon,
      ...(byName.gps_altitude !== undefined ? { altitude_m: byName.gps_altitude } : {}),
      ...(byName.gps_datestamp ? { datestamp: byName.gps_datestamp } : {}),
    }, `${source}.gps`, 'meta:gps:exif'));
  }
  // thumbnail lives in IFD1
  const thumb = entries.filter(e => e.section === 'ifd1');
  if (thumb.length) caps.add('meta:embedded-thumbnail:exif');
  return { facts, caps: [...caps] };
}

// icc profile: description + class from the profile header/tags.
export function iccFacts(profile, source, baseOffset = 0) {
  const facts = [];
  if (!profile || profile.length < 128) return facts;
  const ascii = (a, z) => Buffer.from(profile.subarray(a, z)).toString('latin1');
  const u32be = o => (profile[o] * 2 ** 24 + profile[o + 1] * 2 ** 16 + profile[o + 2] * 256 + profile[o + 3]) >>> 0;
  const info = { class: ascii(12, 16).trim(), color_space: ascii(16, 20).trim(), size: profile.length };
  // creation date at bytes 24..35 (u16be fields) — the profile's date, labeled as such
  const u16be = o => profile[o] * 256 + profile[o + 1];
  const y = u16be(24);
  if (y > 1900 && y < 2100) {
    info.profile_created = `${y}-${String(u16be(26)).padStart(2, '0')}-${String(u16be(28)).padStart(2, '0')}`;
  }
  try {
    const tagCount = u32be(128);
    for (let i = 0; i < Math.min(tagCount, 64); i++) {
      const e = 132 + i * 12;
      if (e + 12 > profile.length) break;
      if (ascii(e, e + 4) !== 'desc') continue;
      const off = u32be(e + 4), size = u32be(e + 8);
      if (off + 12 > profile.length) break;
      const type = ascii(off, off + 4);
      if (type === 'desc') {
        const len = u32be(off + 8);
        info.description = ascii(off + 12, off + 12 + Math.min(len, size - 12, 256)).replace(/\0+$/, '').trim();
      } else if (type === 'mluc' && off + 28 <= profile.length) {
        const recLen = u32be(off + 20), recOff = u32be(off + 24);
        if (off + recOff + recLen <= profile.length) {
          info.description = Buffer.from(profile.subarray(off + recOff, off + recOff + recLen))
            .swap16().toString('utf16le').replace(/\0+$/, '').trim();
        }
      }
    }
  } catch { /* header facts stand */ }
  facts.push({ kind: 'meta.icc', value: info, source, cap: `meta:icc:${source.split('.')[0]}`, offset: baseOffset });
  return facts;
}

// xmp packet: the handful of fields worth normalizing, rest stays a presence cap.
export function xmpFacts(packet, source, baseOffset = 0) {
  const facts = [];
  const text = typeof packet === 'string' ? packet : Buffer.from(packet).toString('utf8');
  const cap = `meta:xmp:${source.split('.')[0]}`;
  const grab = (re, key, kind = 'meta.text') => {
    const m = re.exec(text);
    if (m) facts.push({ kind, value: kind === 'meta.text' ? { key, value: m[1].slice(0, 500) } : m[1], source: `${source}.${key}`, cap, offset: baseOffset });
  };
  grab(/xmp:CreateDate="([^"]+)"/, 'create_date', 'meta.timestamp');
  grab(/xmp:ModifyDate="([^"]+)"/, 'modify_date', 'meta.timestamp');
  grab(/xmp:CreatorTool="([^"]+)"/, 'creator_tool');
  grab(/photoshop:Credit="([^"]+)"/, 'credit');
  grab(/<dc:creator>\s*<rdf:Seq>\s*<rdf:li>([^<]+)</, 'creator');
  grab(/<dc:title>\s*<rdf:Alt>\s*<rdf:li[^>]*>([^<]+)</, 'title');
  if (/c2pa|contentcredentials/i.test(text)) {
    facts.push({ kind: 'meta.text', value: { key: 'c2pa_reference', value: 'present in xmp' }, source, cap: 'provenance:c2pa:xmp', offset: baseOffset });
  }
  return facts;
}
