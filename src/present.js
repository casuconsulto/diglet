// presentation layer: caps claim facts and control how they read.
//
// every fact carries the cap that produced it. a presenter declares
// which caps (or fact kinds) it claims, a section title, and how its
// claimed facts become human rows. first matching presenter wins, in
// registry order; unclaimed facts land in "other facts" verbatim.
// the raw fact list stays in the report untouched — presentation is
// a reading of it, not a replacement.
//
// section: { id, title, caps: [claimed cap strings], rows: [{label, value, detail?}] }

const humanize = key => key.replace(/_/g, ' ');

const ENUMS = {
  color_space: { 1: 'sRGB', 2: 'Adobe RGB', 65535: 'uncalibrated' },
  orientation: { 1: 'normal', 2: 'mirrored horizontal', 3: 'rotated 180°', 4: 'mirrored vertical', 5: 'mirrored + rotated 270°', 6: 'rotated 90° cw', 7: 'mirrored + rotated 90°', 8: 'rotated 270° cw' },
  resolution_unit: { 1: 'none', 2: 'inches', 3: 'centimeters' },
  focal_plane_resolution_unit: { 1: 'none', 2: 'inches', 3: 'centimeters', 4: 'millimeters', 5: 'micrometers' },
  exposure_program: { 0: 'not defined', 1: 'manual', 2: 'normal program', 3: 'aperture priority', 4: 'shutter priority', 5: 'creative program', 6: 'action program', 7: 'portrait mode', 8: 'landscape mode' },
  metering_mode: { 0: 'unknown', 1: 'average', 2: 'center-weighted average', 3: 'spot', 4: 'multi-spot', 5: 'pattern', 6: 'partial', 255: 'other' },
  light_source: { 0: 'unknown', 1: 'daylight', 2: 'fluorescent', 3: 'tungsten', 4: 'flash', 9: 'fine weather', 10: 'cloudy', 11: 'shade' },
  exposure_mode: { 0: 'auto exposure', 1: 'manual exposure', 2: 'auto bracket' },
  white_balance: { 0: 'auto', 1: 'manual' },
  scene_capture_type: { 0: 'standard', 1: 'landscape', 2: 'portrait', 3: 'night scene' },
  sensing_method: { 1: 'not defined', 2: 'one-chip color area', 3: 'two-chip color area', 4: 'three-chip color area', 5: 'color sequential area', 7: 'trilinear', 8: 'color sequential linear' },
  custom_rendered: { 0: 'normal', 1: 'custom' },
  contrast: { 0: 'normal', 1: 'soft', 2: 'hard' },
  saturation: { 0: 'normal', 1: 'low', 2: 'high' },
  sharpness: { 0: 'normal', 1: 'soft', 2: 'hard' },
  compression: { 1: 'uncompressed', 6: 'jpeg' },
  photometric_interpretation: { 0: 'white is zero', 1: 'black is zero', 2: 'rgb', 3: 'palette', 4: 'transparency mask', 5: 'cmyk', 6: 'ycbcr', 8: 'cielab' },
};

function formatExifValue(key, value) {
  if (value && typeof value === 'object' && !Array.isArray(value) && 'bytes' in value) {
    return `${value.bytes} bytes (not decoded)`;
  }
  if (ENUMS[key] && ENUMS[key][value] !== undefined) return ENUMS[key][value];
  switch (key) {
    case 'f_number': case 'max_aperture_value': return `f/${value}`;
    case 'exposure_time': return value < 1 && value > 0 ? `1/${Math.round(1 / value)}s` : `${value}s`;
    case 'focal_length': case 'focal_length_35mm': return `${value}mm${key.endsWith('35mm') ? ' (35mm equiv)' : ''}`;
    case 'iso_speed': return `ISO ${value}`;
    case 'exposure_bias_value': return `${value > 0 ? '+' : ''}${value} EV`;
    case 'digital_zoom_ratio': return `${value}×`;
    case 'subject_distance': return `${value}m`;
    case 'flash': {
      if (typeof value !== 'number') return String(value);
      const fired = value & 1;
      return fired ? 'fired' : 'did not fire';
    }
    case 'x_resolution': case 'y_resolution':
    case 'focal_plane_x_resolution': case 'focal_plane_y_resolution':
      return `${value}`;
    case 'gps_altitude': return `${value}m`;
    default:
      return Array.isArray(value) ? value.join(', ') : String(value);
  }
}

const JPEG_MARKERS = {
  ffd8: 'SOI start of image', ffe0: 'APP0 jfif', ffe1: 'APP1 exif/xmp', ffe2: 'APP2 icc',
  ffdb: 'DQT quantization table', ffc0: 'SOF0 baseline frame', ffc2: 'SOF2 progressive frame',
  ffc4: 'DHT huffman table', ffda: 'SOS scan data', fffe: 'COM comment', ffdd: 'DRI restart interval',
  ffeb: 'APP11 jumbf/c2pa', ffe3: 'APP3', ffe4: 'APP4', ffe5: 'APP5', ffe6: 'APP6', ffe7: 'APP7',
  ffe8: 'APP8', ffe9: 'APP9', ffea: 'APP10', ffec: 'APP12', ffed: 'APP13 photoshop', ffee: 'APP14 adobe',
  ffd9: 'EOI end of image',
};

const row = (label, value, detail) => ({ label, value: String(value), ...(detail ? { detail } : {}) });
const kvRows = facts => facts.map(f => row(humanize(f.value.key), formatExifValue(f.value.key, f.value.value), f.source));

// presenter registry: order is claim priority.
export const PRESENTERS = [
  {
    id: 'image', title: 'image',
    claims: f => f.kind === 'image.dimensions',
    render: facts => facts.map(f => row('dimensions',
      `${f.value.width} × ${f.value.height}`,
      [f.value.bit_depth ? `${f.value.bit_depth}-bit` : null,
       f.value.alpha ? 'alpha' : null, f.value.animation ? 'animated' : null]
        .filter(Boolean).join(', ') || f.source)),
  },
  {
    id: 'when', title: 'when',
    claims: f => f.kind === 'meta.timestamp',
    render: facts => [...facts]
      .sort((a, b) => String(a.value).localeCompare(String(b.value)))
      .map(f => row(f.source.replace(/^[^.]+\./, '').replace(/[._]/g, ' '), f.value, f.source)),
  },
  {
    id: 'location', title: 'location',
    claims: f => f.kind === 'meta.gps',
    render: facts => facts.flatMap(f => [
      row('coordinates', `${f.value.latitude}, ${f.value.longitude}`,
        `https://www.openstreetmap.org/?mlat=${f.value.latitude}&mlon=${f.value.longitude}#map=15/${f.value.latitude}/${f.value.longitude}`),
      ...(f.value.altitude_m !== undefined ? [row('altitude', `${f.value.altitude_m}m`)] : []),
      ...(f.value.datestamp ? [row('gps date', f.value.datestamp)] : []),
    ]),
  },
  {
    id: 'camera', title: 'camera & exif',
    claims: f => ['meta:text:exif', 'meta:number:exif', 'meta:camera:exif', 'meta:maker-note:exif', 'meta:embedded-thumbnail:exif'].includes(f.cap),
    render: kvRows,
  },
  {
    id: 'color', title: 'color profile',
    claims: f => f.kind === 'meta.icc',
    render: facts => facts.flatMap(f => [
      ...(f.value.description ? [row('profile', f.value.description, f.source)] : []),
      ...(f.value.profile_name && f.value.profile_name !== f.value.description
        ? [row('profile name in file', f.value.profile_name)] : []),
      row('color space', f.value.color_space ?? 'unknown',
        [f.value.class, f.value.size ? `${f.value.size} bytes` : null].filter(Boolean).join(', ')),
      ...(f.value.profile_created ? [row('profile created', f.value.profile_created, 'the profile\u2019s date, not the image\u2019s')] : []),
    ]),
  },
  {
    id: 'xmp', title: 'xmp',
    claims: f => f.cap?.startsWith('meta:xmp:'),
    render: kvRows,
  },
  {
    id: 'provenance', title: 'provenance',
    claims: f => f.cap?.startsWith('provenance:'),
    render: kvRows,
  },
  {
    id: 'audio', title: 'audio',
    claims: f => f.kind === 'audio.format',
    render: facts => facts.map(f => row('stream',
      `${f.value.channels}ch · ${f.value.sample_rate}hz · ${f.value.bits_per_sample}-bit`, f.source)),
  },
  {
    id: 'entries', title: 'entries',
    claims: f => f.kind === 'structure.entry',
    render: facts => facts.map(f => row(f.value.name,
      `${f.value.size} bytes`, f.value.modified ? `modified ${f.value.modified}` : undefined)),
  },
  {
    id: 'structure', title: 'structure',
    claims: f => f.kind === 'structure.chunk',
    render: facts => {
      const byType = new Map();
      for (const f of facts) {
        const t = f.value.type;
        const cur = byType.get(t) ?? { count: 0, bytes: 0, first: f.offset };
        cur.count++; cur.bytes += f.value.length ?? 0;
        byType.set(t, cur);
      }
      return [...byType.entries()].map(([type, v]) => row(
        JPEG_MARKERS[type] ?? type,
        v.count > 1 ? `${v.count} × · ${v.bytes} bytes total` : `${v.bytes} bytes`,
        `first at offset ${v.first}`));
    },
  },
  {
    id: 'strings', title: 'interesting strings',
    claims: f => f.kind.startsWith('string.'),
    render: facts => facts.map(f => row(f.kind.replace('string.', ''), f.value, `offset ${f.offset}`)),
  },
  {
    id: 'metadata', title: 'metadata',
    claims: f => f.kind === 'meta.text' || (f.kind === 'meta.number' && f.value?.key),
    render: kvRows,
  },
  {
    id: 'bytes', title: 'bytes',
    claims: f => f.kind === 'hash' || f.kind === 'bytes.entropy' || f.kind === 'bytes.embedded' ||
                 (f.kind === 'meta.number' && !f.value?.key),
    render: facts => {
      const spikes = facts.filter(f => f.source.endsWith('entropy-window'));
      const rest = facts.filter(f => !f.source.endsWith('entropy-window'));
      const rows = rest.map(f => {
      if (f.kind === 'hash') return row(f.source.replace('generic.', ''), f.value);
      if (f.kind === 'bytes.entropy') return row('entropy',
        `${f.value} bits/byte`, f.value > 7.9 ? 'near-maximal: compressed/encrypted/packed' : undefined);
      if (f.kind === 'bytes.embedded') return row('embedded signature', f.value, `offset ${f.offset}`);
      if (f.source === 'generic.string-count') return row('strings found', f.value,
        f.value >= 800 ? 'count capped' : undefined);
      return row(humanize(f.source.replace(/^[^.]+\./, '')), f.value);
      });
      if (spikes.length) {
        const max = Math.max(...spikes.map(s => s.value));
        rows.push(row('high-entropy regions', `${spikes.length} window(s), max ${max} bits/byte`,
          `first at offset ${spikes[0].offset}`));
      }
      return rows;
    },
  },
];

export function present(report) {
  const unclaimed = [...report.facts];
  const sections = [];
  for (const p of PRESENTERS) {
    const claimed = [];
    for (let i = unclaimed.length - 1; i >= 0; i--) {
      if (p.claims(unclaimed[i])) claimed.unshift(unclaimed.splice(i, 1)[0]);
    }
    if (!claimed.length) continue;
    sections.push({
      id: p.id, title: p.title,
      caps: [...new Set(claimed.map(f => f.cap))],
      rows: p.render(claimed, report),
    });
  }
  if (unclaimed.length) {
    sections.push({
      id: 'other', title: 'other facts',
      caps: [...new Set(unclaimed.map(f => f.cap))],
      rows: unclaimed.map(f => row(f.source,
        typeof f.value === 'object' ? JSON.stringify(f.value) : f.value, f.kind)),
    });
  }
  return sections;
}
