// diglet core: bytes in, report out. nothing stored, nothing shelled out to.

import { identify } from './identify.js';
import { PLUGINS, generic } from './plugins.js';
import { runPatterns } from './patterns.js';
import { present, validatePresenter } from './present.js';

export const MAX_BYTES = 64 * 1024 * 1024;

export function dig(bytes, { filename = null, presenters = [] } = {}) {
  for (const p of presenters) {
    const errors = validatePresenter(p);
    if (errors.length) throw new Error(`invalid presenter ${p?.id ?? '?'}: ${errors.join('; ')}`);
  }
  if (!(bytes instanceof Uint8Array)) bytes = new Uint8Array(bytes);
  const identity = identify(bytes, filename);
  const caps = new Set();
  const facts = [];
  const errors = [];
  let logicalEnd = null, truncated = false, strings = null;

  const run = plugin => {
    try {
      const r = plugin.extract(bytes, { identity, filename });
      for (const c of r.caps) caps.add(c);
      facts.push(...r.facts);
      if (r.logicalEnd != null) logicalEnd = r.logicalEnd;
      if (r.truncated) truncated = true;
      if (r.strings) strings = r.strings;
    } catch (err) {
      // hostile file degrades one plugin, never the report
      errors.push({ plugin: plugin.id, error: String(err?.message ?? err) });
    }
  };

  for (const p of PLUGINS) if (p.formats.includes(identity.format)) run(p);
  run(generic);

  const capList = [...caps].sort();
  const report = {
    tool: 'diglet',
    version: 1,
    filename,
    size: bytes.length,
    identity,
    caps: capList,
    facts,
    patterns: runPatterns({ identity, size: bytes.length, caps: capList, facts, logicalEnd, truncated }),
    errors,
    strings: strings ?? { total: 0, stored: 0, truncated: false, items: [] },
  };
  report.presentation = present(report, presenters);
  return report;
}
