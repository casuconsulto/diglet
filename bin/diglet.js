#!/usr/bin/env node
// diglet cli: diglet [--json] <file...>   (use - for stdin)
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { runDig } from '../src/run.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const files = args.filter(a => a !== '--json');
if (!files.length || args.includes('--help')) {
  console.log('usage: diglet [--json] <file...>   (- reads stdin)');
  process.exit(files.length ? 0 : 2);
}

function summarize(r) {
  const lines = [];
  lines.push(`${r.filename ?? '(stdin)'} — ${r.size} bytes`);
  lines.push(`  identity: ${r.identity.format ?? 'unknown'} (${r.identity.mime})` +
    (r.identity.extension ? `, extension .${r.identity.extension}` +
      (r.identity.extension_match === false ? ' MISMATCH' : '') : ''));
  lines.push(`  caps: ${r.caps.join(' ')}`);
  for (const f of r.facts) {
    if (f.kind === 'hash') lines.push(`  ${f.source}: ${f.value}`);
    else if (f.kind === 'meta.timestamp') lines.push(`  time ${f.source}: ${f.value}`);
    else if (f.kind === 'meta.text') lines.push(`  ${f.source}: ${f.value.key} = ${f.value.value}`);
    else if (f.kind === 'meta.number' && f.value?.key) lines.push(`  ${f.source}: ${f.value.key} = ${JSON.stringify(f.value.value)}`);
    else if (f.kind === 'meta.gps') lines.push(`  gps: ${f.value.latitude}, ${f.value.longitude}${f.value.altitude_m !== undefined ? ` alt ${f.value.altitude_m}m` : ''}`);
    else if (f.kind === 'meta.icc') lines.push(`  icc: ${f.value.description ?? f.value.profile_name ?? ''} (${f.value.color_space ?? ''} ${f.value.class ?? ''}, ${f.value.size} bytes)`);
    else if (f.kind === 'image.dimensions') lines.push(`  dimensions: ${f.value.width}x${f.value.height}`);
    else if (f.kind === 'audio.format') lines.push(`  audio: ${f.value.channels}ch ${f.value.sample_rate}hz ${f.value.bits_per_sample}bit`);
    else if (f.kind === 'structure.entry') lines.push(`  entry: ${f.value.name} (${f.value.size} bytes, modified ${f.value.modified})`);
  }
  for (const p of r.patterns) lines.push(`  [${p.severity}] ${p.id}: ${p.summary}`);
  for (const e of r.errors) lines.push(`  plugin error (${e.plugin}): ${e.error}`);
  return lines.join('\n');
}

let failed = false;
for (const file of files) {
  try {
    const bytes = file === '-'
      ? await new Promise((res, rej) => { const c = []; process.stdin.on('data', d => c.push(d)); process.stdin.on('end', () => res(Buffer.concat(c))); process.stdin.on('error', rej); })
      : await readFile(file);
    const report = await runDig(bytes, { filename: file === '-' ? null : basename(file) });
    console.log(json ? JSON.stringify(report, null, 2) : summarize(report));
  } catch (err) {
    failed = true;
    console.error(`diglet: ${file}: ${err.message}`);
  }
}
process.exit(failed ? 1 : 0);
