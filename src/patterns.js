// pattern layer: findings over facts + identity, never raw format internals.
// a pattern is a finding with evidence, not a verdict.

const finding = (id, severity, summary, evidence) => ({ id, severity, summary, evidence });

export function runPatterns({ identity, size, caps, facts, logicalEnd, truncated, childFormats = [] }) {
  const out = [];

  if (identity.extension_match === false) {
    out.push(finding('extension-mismatch', 'high',
      `extension .${identity.extension} says ${identity.extension_format}, magic bytes say ${identity.format}`,
      [{ extension: identity.extension, magic_format: identity.format }]));
  }
  if (!identity.format && identity.extension_format) {
    out.push(finding('unrecognized-content', 'medium',
      `extension .${identity.extension} claims ${identity.extension_format} but no known signature matches`,
      [{ extension: identity.extension }]));
  }
  if (truncated) {
    out.push(finding('truncated', 'high',
      'declared structure runs past end of file, or the format end marker is missing',
      [{ size }]));
  }
  if (logicalEnd != null && logicalEnd < size) {
    const trailing = size - logicalEnd;
    // tolerate a trailing newline or two after pdf %%EOF
    if (trailing > 2) {
      out.push(finding('trailing-data', 'high',
        `${trailing} bytes after the format's logical end (offset ${logicalEnd})`,
        [{ logical_end: logicalEnd, trailing_bytes: trailing }]));
    }
  }

  // timestamp disagreement across sources (> 1 day apart, both parseable)
  const stamps = facts.filter(f => f.kind === 'meta.timestamp')
    .map(f => ({ ...f, t: Date.parse(f.value) })).filter(f => !Number.isNaN(f.t));
  if (stamps.length > 1) {
    const sorted = [...stamps].sort((a, b) => a.t - b.t);
    const spreadDays = (sorted.at(-1).t - sorted[0].t) / 86400000;
    if (spreadDays > 1) {
      out.push(finding('timestamp-disagreement', 'medium',
        `timestamps from different sources disagree by ${Math.round(spreadDays)} days`,
        sorted.map(s => ({ source: s.source, value: s.value }))));
    }
    const future = stamps.filter(s => s.t > Date.now() + 86400000);
    if (future.length) {
      out.push(finding('future-timestamp', 'medium',
        'a timestamp is set in the future',
        future.map(s => ({ source: s.source, value: s.value }))));
    }
  }

  const embedded = facts.filter(f => f.kind === 'bytes.embedded' && f.offset > 0);
  // a zip's own entries and a jpeg thumbnail are structure, not carving finds;
  // flag embedded signatures that are not the container's own format
  const foreign = embedded.filter(f => f.value !== identity.format && !childFormats.includes(f.value));
  if (foreign.length) {
    out.push(finding('embedded-files', 'medium',
      `${foreign.length} embedded file signature(s) at nonzero offsets`,
      foreign.slice(0, 20).map(f => ({ format: f.value, offset: f.offset }))));
  }

  const gps = facts.filter(f => f.kind === 'meta.gps');
  if (gps.length) {
    out.push(finding('gps-coordinates-embedded', 'medium',
      'gps coordinates are embedded in the file metadata',
      gps.map(g => g.value)));
  }

  const interesting = facts.filter(f => f.kind.startsWith('string.'));
  if (interesting.length) {
    const byKind = {};
    for (const f of interesting) (byKind[f.kind] ??= []).push(f.value);
    out.push(finding('interesting-strings', interesting.some(f => f.kind === 'string.keylike') ? 'high' : 'low',
      `${interesting.length} url/email/path/key-looking string(s)`,
      Object.entries(byKind).map(([kind, values]) => ({ kind, values: values.slice(0, 10) }))));
  }

  const overall = facts.find(f => f.source === 'generic.entropy');
  // compressed formats are supposed to look like noise; entropy only
  // means something when the format doesn't explain it
  const compressedFormat = ['png', 'jpeg', 'webp', 'gif', 'mp3', 'zip', 'gzip'].includes(identity.format);
  if (overall && overall.value > 7.9 && size > 4096 && !compressedFormat) {
    out.push(finding('near-maximal-entropy', 'medium',
      `overall entropy ${overall.value} bits/byte: compressed, encrypted, or packed content`,
      [{ entropy: overall.value, size }]));
  }
  const spikes = facts.filter(f => f.source === 'generic.entropy-window');
  if (spikes.length && !(overall && overall.value > 7.9)) {
    out.push(finding('entropy-spikes', 'low',
      `${spikes.length} high-entropy region(s) inside otherwise structured content`,
      spikes.slice(0, 10).map(s => ({ offset: s.offset, entropy: s.value }))));
  }

  // metadata absence where the format normally carries it
  const hasMeta = caps.some(c => c.startsWith('meta:'));
  if (['jpeg', 'png', 'mp3', 'pdf'].includes(identity.format) && !hasMeta) {
    out.push(finding('metadata-absent', 'low',
      `${identity.format} carries no metadata at all: stripped, or never written`,
      [{ format: identity.format, caps }]));
  }

  const order = { high: 0, medium: 1, low: 2 };
  return out.sort((a, b) => order[a.severity] - order[b.severity]);
}
