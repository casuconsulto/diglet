// diglet core: bytes in, report out. nothing stored, nothing shelled out to.

import { identify } from './identify.js';
import { PLUGINS, generic } from './plugins.js';
import { MORE_PLUGINS } from './more-plugins.js';
const ALL_PLUGINS = [...PLUGINS, ...MORE_PLUGINS];
import { runPatterns } from './patterns.js';
import { present, validatePresenter } from './present.js';

export const MAX_BYTES = 64 * 1024 * 1024;

// container expansion: entries a plugin can hand back as bytes get
// dug recursively. depth and a shared budget keep zip bombs boring.
export const EXPANSION = { maxDepth: 3, maxChildren: 200, maxTotalBytes: 64 * 1024 * 1024 };

export function dig(bytes, { filename = null, presenters = [], depth = 0, budget = null, expand = true } = {}) {
  if (!budget) budget = { children: EXPANSION.maxChildren, bytes: EXPANSION.maxTotalBytes };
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
  const entryBytes = [];

  const run = plugin => {
    try {
      const r = plugin.extract(bytes, { identity, filename });
      for (const c of r.caps) caps.add(c);
      facts.push(...r.facts);
      if (r.logicalEnd != null) logicalEnd = r.logicalEnd;
      if (r.truncated) truncated = true;
      if (r.strings) strings = r.strings;
      if (r.entries) entryBytes.push(...r.entries);
    } catch (err) {
      // hostile file degrades one plugin, never the report
      errors.push({ plugin: plugin.id, error: String(err?.message ?? err) });
    }
  };

  for (const p of ALL_PLUGINS) if (p.formats.includes(identity.format)) run(p);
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
    patterns: [],
    errors,
    strings: strings ?? { total: 0, stored: 0, truncated: false, items: [] },
  };
  if (expand && entryBytes.length) {
    caps.add('container:expandable');
    report.caps = [...caps].sort();
    report.children = entryBytes.map(entry => {
      const child = { name: entry.name, size: entry.size ?? entry.bytes?.length ?? null };
      if (!entry.bytes) {
        child.expandable = false;
        child.reason = entry.reason ?? 'entry bytes unavailable';
      } else if (depth >= EXPANSION.maxDepth) {
        child.expandable = false;
        child.reason = `depth cap (${EXPANSION.maxDepth}) reached`;
      } else if (budget.children <= 0 || budget.bytes < entry.bytes.length) {
        child.expandable = false;
        child.reason = 'expansion budget exhausted';
      } else {
        budget.children--;
        budget.bytes -= entry.bytes.length;
        child.expandable = true;
        child.report = dig(entry.bytes, { filename: entry.name, presenters, depth: depth + 1, budget, expand });
      }
      return child;
    });
  }
  const childFormats = [];
  const collectFormats = (rep) => {
    for (const c of rep.children ?? []) {
      if (c.report) { childFormats.push(c.report.identity.format); collectFormats(c.report); }
    }
  };
  collectFormats(report);
  report.patterns = runPatterns({ identity, size: bytes.length, caps: report.caps, facts, logicalEnd, truncated, childFormats });
  report.presentation = present(report, presenters);
  return report;
}
