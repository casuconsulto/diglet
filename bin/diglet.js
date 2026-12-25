#!/usr/bin/env node
// diglet cli: diglet [--json] <file...>   (use - for stdin)
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { runDig } from '../src/run.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const showStrings = args.includes('--strings');
const files = args.filter(a => a !== '--json' && a !== '--strings');
if (!files.length || args.includes('--help')) {
  console.log('usage: diglet [--json] [--strings] <file...>   (- reads stdin)');
  process.exit(files.length ? 0 : 2);
}

function summarize(r, indent = '') {
  const lines = [];
  lines.push(`${indent}${r.filename ?? '(stdin)'} — ${r.size} bytes`);
  lines.push(`${indent}  identity: ${r.identity.format ?? 'unknown'} (${r.identity.mime})` +
    (r.identity.extension ? `, extension .${r.identity.extension}` +
      (r.identity.extension_match === false ? ' MISMATCH' : '') : ''));
  lines.push(`${indent}  caps: ${r.caps.join(' ')}`);
  for (const sec of r.presentation ?? []) {
    lines.push(`${indent}  ${sec.title}:`);
    for (const row of sec.rows) lines.push(`${indent}    ${row.label}: ${row.value}${row.detail ? ` (${row.detail})` : ''}`);
  }
  for (const p of r.patterns) lines.push(`${indent}  [${p.severity}] ${p.id}: ${p.summary}`);
  for (const e of r.errors) lines.push(`${indent}  plugin error (${e.plugin}): ${e.error}`);
  for (const child of r.children ?? []) {
    if (child.report) lines.push(summarize(child.report, indent + '  ↳ '));
    else lines.push(`${indent}  ↳ ${child.name} — not expanded: ${child.reason}`);
  }
  return lines.join('\n');
}

let failed = false;
for (const file of files) {
  try {
    const bytes = file === '-'
      ? await new Promise((res, rej) => { const c = []; process.stdin.on('data', d => c.push(d)); process.stdin.on('end', () => res(Buffer.concat(c))); process.stdin.on('error', rej); })
      : await readFile(file);
    const report = await runDig(bytes, { filename: file === '-' ? null : basename(file) });
    if (json) console.log(JSON.stringify(report, null, 2));
    else {
      console.log(summarize(report));
      if (showStrings) {
        console.log(`  strings (${report.strings.stored} of ${report.strings.total}${report.strings.truncated ? ', truncated in report' : ''}):`);
        for (const s of report.strings.items) console.log(`    ${s.offset}\t${s.encoding}\t${s.text}`);
      }
    }
  } catch (err) {
    failed = true;
    console.error(`diglet: ${file}: ${err.message}`);
  }
}
process.exit(failed ? 1 : 0);
