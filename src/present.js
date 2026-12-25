// presentation layer: caps claim facts and control how they read.
//
// declarative first, programmatic second. a presenter is data:
//
//   {
//     id, title,
//     claims: { caps: ['meta:icc:*'], kinds: ['meta.icc'] },
//     rows: { mode: 'kv' }                     // key/value facts
//         | { mode: 'each', label: '{...}', value: '{...}', detail: '{...}' }
//         | { mode: 'aggregate', groupBy: 'value.type', labelMap: {...} }
//         | { mode: 'fields', fields: [{ label, value, detail, when }] },
//     sortBy: 'value',
//   }
//
// templates interpolate {path} against the fact ({value}, {source},
// {offset}, {value.key}, {value.width}...). no eval, ever: a
// declarative presenter is safe to accept from anywhere, which is
// the point — custom presenters can be plain json.
//
// the escape hatch: a presenter may carry render(facts, report,
// helpers) code instead of rows, for presentation the template
// language can't say (map links, conditional rows, spike
// aggregation). programmatic presenters are in-process only; they
// are never accepted over the wire.
//
// first matching presenter wins, in registry order; every fact is
// claimed exactly once; unclaimed facts land in "other facts".
// raw facts stay in the report untouched.

const humanize = key => String(key).replace(/_/g, ' ');

// value formatters are data too: enum maps + unit templates per key.
// a presenter (or a custom one) can extend these via `formats`.
export const ENUMS = {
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

// unit templates: {v} is the value; 'reciprocal' is the one named
// transform templates can't express (1/125s), still data-selected.
export const UNIT_FORMATS = {
  f_number: 'f/{v}', max_aperture_value: 'f/{v}',
  focal_length: '{v}mm', focal_length_35mm: '{v}mm (35mm equiv)',
  iso_speed: 'ISO {v}', digital_zoom_ratio: '{v}×',
  subject_distance: '{v}m', gps_altitude: '{v}m',
  exposure_time: { transform: 'reciprocal-seconds' },
  exposure_bias_value: { transform: 'signed-ev' },
  flash: { transform: 'flash-bit' },
};

export function formatValue(key, value, formats = {}) {
  if (value && typeof value === 'object' && !Array.isArray(value) && 'bytes' in value) {
    return `${value.bytes} bytes (not decoded)`;
  }
  const enums = { ...ENUMS, ...(formats.enums ?? {}) };
  if (enums[key] && enums[key][value] !== undefined) return enums[key][value];
  const unit = { ...UNIT_FORMATS, ...(formats.units ?? {}) }[key];
  if (typeof unit === 'string') return unit.replace('{v}', value);
  if (unit?.transform === 'reciprocal-seconds') {
    return value < 1 && value > 0 ? `1/${Math.round(1 / value)}s` : `${value}s`;
  }
  if (unit?.transform === 'signed-ev') return `${value > 0 ? '+' : ''}${value} EV`;
  if (unit?.transform === 'flash-bit') {
    return typeof value === 'number' ? (value & 1 ? 'fired' : 'did not fire') : String(value);
  }
  return Array.isArray(value) ? value.join(', ') : String(value);
}

const getPath = (obj, path) => path.split('.').reduce((o, k) => o?.[k], obj);
export const interpolate = (template, fact) =>
  String(template).replace(/\{([\w.]+)\}/g, (_, path) => {
    const v = getPath(fact, path);
    return v === undefined || v === null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v);
  });
// null when any placeholder is missing, so detail lines vanish
// instead of reading "modified " or "modified null"
const interpolateStrict = (template, fact) => {
  let missing = false;
  const out = String(template).replace(/\{([\w.]+)\}/g, (_, path) => {
    const v = getPath(fact, path);
    if (v === undefined || v === null) { missing = true; return ''; }
    return typeof v === 'object' ? JSON.stringify(v) : String(v);
  });
  return missing ? undefined : out;
};

const row = (label, value, detail) =>
  ({ label: String(label), value: String(value), ...(detail ? { detail: String(detail) } : {}) });

// --- declarative row modes ---

const ROW_MODES = {
  // key/value facts: label from value.key, value formatted by key
  kv: (spec, facts, presenter) => facts.map(f => row(
    humanize(f.value.key),
    formatValue(f.value.key, f.value.value, presenter.formats),
    spec.detail === false ? undefined : f.source)),

  // one row per fact, templates against the fact
  each: (spec, facts) => facts.map(f => row(
    (() => {
      let label = interpolate(spec.label ?? '{source}', f);
      if (spec.labelStripPattern) label = label.replace(new RegExp(spec.labelStripPattern), '');
      if (spec.labelHumanize) label = label.replace(/[._]/g, ' ');
      return label;
    })(),
    interpolate(spec.value ?? '{value}', f),
    spec.detail ? interpolateStrict(spec.detail, f) : undefined)),

  // group facts, count + byte total per group
  aggregate: (spec, facts) => {
    const groups = new Map();
    for (const f of facts) {
      const key = getPath(f, spec.groupBy ?? 'value.type');
      const cur = groups.get(key) ?? { count: 0, bytes: 0, first: f.offset };
      cur.count++;
      cur.bytes += getPath(f, spec.bytesFrom ?? 'value.length') ?? 0;
      groups.set(key, cur);
    }
    return [...groups.entries()].map(([key, v]) => row(
      spec.labelMap?.[key] ?? key,
      v.count > 1 ? `${v.count} × · ${v.bytes} bytes total` : `${v.bytes} bytes`,
      `first at offset ${v.first}`));
  },

  // fixed field list per fact; `when` names a value field that must exist
  fields: (spec, facts) => facts.flatMap(f => spec.fields
    .filter(field => !field.when || getPath(f, field.when) !== undefined)
    .map(field => row(field.label,
      interpolate(field.value, f),
      field.detail ? interpolateStrict(field.detail, f) : undefined))),
};

const JPEG_MARKERS = {
  ffd8: 'SOI start of image', ffe0: 'APP0 jfif', ffe1: 'APP1 exif/xmp', ffe2: 'APP2 icc',
  ffdb: 'DQT quantization table', ffc0: 'SOF0 baseline frame', ffc2: 'SOF2 progressive frame',
  ffc4: 'DHT huffman table', ffda: 'SOS scan data', fffe: 'COM comment', ffdd: 'DRI restart interval',
  ffeb: 'APP11 jumbf/c2pa', ffe3: 'APP3', ffe4: 'APP4', ffe5: 'APP5', ffe6: 'APP6', ffe7: 'APP7',
  ffe8: 'APP8', ffe9: 'APP9', ffea: 'APP10', ffec: 'APP12', ffed: 'APP13 photoshop', ffee: 'APP14 adobe',
  ffd9: 'EOI end of image',
};

// --- the registry: declarative unless marked programmatic ---

export const PRESENTERS = [
  {
    id: 'image', title: 'image',
    claims: { kinds: ['image.dimensions'] },
    rows: { mode: 'fields', fields: [
      { label: 'dimensions', value: '{value.width} × {value.height}', detail: '{source}' },
    ] },
  },
  {
    id: 'when', title: 'when',
    claims: { kinds: ['meta.timestamp'] },
    sortBy: 'value',
    rows: { mode: 'each', label: '{source}', labelStripPattern: '^[^.]+\\.', labelHumanize: true, value: '{value}', detail: '{source}' },
  },
  {
    id: 'location', title: 'location',
    claims: { kinds: ['meta.gps'] },
    // programmatic: map link + conditional rows
    render: facts => facts.flatMap(f => [
      row('coordinates', `${f.value.latitude}, ${f.value.longitude}`,
        `https://www.openstreetmap.org/?mlat=${f.value.latitude}&mlon=${f.value.longitude}#map=15/${f.value.latitude}/${f.value.longitude}`),
      ...(f.value.altitude_m !== undefined ? [row('altitude', `${f.value.altitude_m}m`)] : []),
      ...(f.value.datestamp ? [row('gps date', f.value.datestamp)] : []),
    ]),
  },
  {
    id: 'camera', title: 'camera & exif',
    claims: { caps: ['meta:text:exif', 'meta:number:exif', 'meta:camera:exif', 'meta:maker-note:exif', 'meta:embedded-thumbnail:exif'] },
    rows: { mode: 'kv' },
  },
  {
    id: 'color', title: 'color profile',
    claims: { kinds: ['meta.icc'] },
    // programmatic: conditional rows + the profile-date caveat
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
    claims: { caps: ['meta:xmp:*'] },
    rows: { mode: 'kv' },
  },
  {
    id: 'provenance', title: 'provenance',
    claims: { caps: ['provenance:*'] },
    rows: { mode: 'kv' },
  },
  {
    id: 'audio', title: 'audio',
    claims: { kinds: ['audio.format'] },
    rows: { mode: 'fields', fields: [
      { label: 'stream', value: '{value.channels}ch · {value.sample_rate}hz · {value.bits_per_sample}-bit', detail: '{source}' },
    ] },
  },
  {
    id: 'entries', title: 'entries',
    claims: { kinds: ['structure.entry'] },
    rows: { mode: 'each', label: '{value.name}', value: '{value.size} bytes', detail: 'modified {value.modified} · {value.method}' },
  },
  {
    id: 'structure', title: 'structure',
    claims: { kinds: ['structure.chunk'] },
    rows: { mode: 'aggregate', groupBy: 'value.type', bytesFrom: 'value.length', labelMap: JPEG_MARKERS },
  },
  {
    id: 'strings', title: 'interesting strings',
    claims: { kinds: ['string.*'] },
    rows: { mode: 'each', label: '{kind}', labelStripPattern: '^string\\.', value: '{value}', detail: 'offset {offset}' },
  },
  {
    id: 'metadata', title: 'metadata',
    claims: { kinds: ['meta.text'], kvNumbers: true },
    rows: { mode: 'kv' },
  },
  {
    id: 'bytes', title: 'bytes',
    claims: { kinds: ['hash', 'bytes.entropy', 'bytes.embedded'], bareNumbers: true },
    // programmatic: entropy interpretation + spike aggregation
    render: (facts, report) => {
      const childFormats = new Set();
      const collect = rep => { for (const c of rep?.children ?? []) { if (c.report) { childFormats.add(c.report.identity.format); collect(c.report); } } };
      collect(report);
      facts = facts.filter(f => f.kind !== 'bytes.embedded' || !childFormats.has(f.value));
      const spikes = facts.filter(f => f.source.endsWith('entropy-window'));
      const embedded = facts.filter(f => f.kind === 'bytes.embedded');
      const rows = facts.filter(f => !f.source.endsWith('entropy-window') && f.kind !== 'bytes.embedded').map(f => {
        if (f.kind === 'hash') return row(f.source.replace('generic.', ''), f.value);
        if (f.kind === 'bytes.entropy') return row('entropy', `${f.value} bits/byte`,
          f.value > 7.9 ? 'near-maximal: compressed/encrypted/packed' : undefined);
        if (f.kind === 'bytes.embedded') return row('embedded signature', f.value, `offset ${f.offset}`);
        if (f.source === 'generic.string-count') return row('strings found', f.value,
          'browse them in the strings pane');
        return row(humanize(f.source.replace(/^[^.]+\./, '')), f.value);
      });
      if (embedded.length) {
        const byFormat = new Map();
        for (const f of embedded) {
          if (!byFormat.has(f.value)) byFormat.set(f.value, []);
          byFormat.get(f.value).push(f.offset);
        }
        for (const [format, offsets] of byFormat) {
          rows.push(row('embedded signature',
            offsets.length > 1 ? `${format} × ${offsets.length}` : format,
            `offset${offsets.length > 1 ? 's' : ''} ${offsets.slice(0, 8).join(', ')}${offsets.length > 8 ? ', …' : ''}`));
        }
      }
      if (spikes.length) {
        rows.push(row('high-entropy regions',
          `${spikes.length} window(s), max ${Math.max(...spikes.map(s => s.value))} bits/byte`,
          `first at offset ${spikes[0].offset}`));
      }
      return rows;
    },
  },
];

// --- claiming + validation ---

const matchPattern = (pattern, value) =>
  pattern.endsWith('*') ? String(value).startsWith(pattern.slice(0, -1)) : pattern === value;

export function claimsFact(presenter, fact) {
  const c = presenter.claims ?? {};
  if (c.caps?.some(p => matchPattern(p, fact.cap))) return true;
  if (c.kinds?.some(p => matchPattern(p, fact.kind))) return true;
  if (c.kvNumbers && fact.kind === 'meta.number' && fact.value?.key) return true;
  if (c.bareNumbers && fact.kind === 'meta.number' && !fact.value?.key) return true;
  return false;
}

// a custom presenter from outside the process must be pure data:
// no functions anywhere, known row mode, bounded size.
export function validatePresenter(p) {
  const errors = [];
  if (!p || typeof p !== 'object') return ['presenter must be an object'];
  if (!p.id || typeof p.id !== 'string') errors.push('id required');
  if (!p.title || typeof p.title !== 'string') errors.push('title required');
  if (!p.claims || (!p.claims.caps?.length && !p.claims.kinds?.length)) {
    errors.push('claims.caps or claims.kinds required');
  }
  if (p.render !== undefined) errors.push('render is programmatic; custom presenters are declarative only');
  if (!p.rows || !ROW_MODES[p.rows.mode]) {
    errors.push(`rows.mode must be one of ${Object.keys(ROW_MODES).join(', ')}`);
  }
  const walk = v => {
    if (typeof v === 'function') errors.push('functions are not allowed in a declarative presenter');
    else if (v && typeof v === 'object') Object.values(v).forEach(walk);
  };
  walk(p);
  if (JSON.stringify(p).length > 16384) errors.push('presenter definition too large');
  return errors;
}

// serializable view of the registry for /api/presenters
export function describePresenters(presenters = PRESENTERS) {
  return presenters.map(p => ({
    id: p.id, title: p.title, claims: p.claims,
    kind: p.render ? 'programmatic' : 'declarative',
    ...(p.rows ? { rows: p.rows } : {}),
    ...(p.sortBy ? { sortBy: p.sortBy } : {}),
  }));
}

export function present(report, customPresenters = []) {
  const registry = [...customPresenters, ...PRESENTERS];
  const unclaimed = [...report.facts];
  const sections = [];
  for (const p of registry) {
    const claimed = [];
    for (let i = unclaimed.length - 1; i >= 0; i--) {
      if (claimsFact(p, unclaimed[i])) claimed.unshift(unclaimed.splice(i, 1)[0]);
    }
    if (!claimed.length) continue;
    if (p.sortBy) claimed.sort((a, b) =>
      String(getPath(a, p.sortBy)).localeCompare(String(getPath(b, p.sortBy))));
    sections.push({
      id: p.id, title: p.title,
      caps: [...new Set(claimed.map(f => f.cap))],
      rows: p.render
        ? p.render(claimed, report, { row, formatValue, humanize })
        : ROW_MODES[p.rows.mode](p.rows, claimed, p),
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
