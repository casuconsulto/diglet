// stateless http api + drop-zone skin.
// bytes in, report out, bytes discarded: no storage, no temp files,
// no request content in logs. laziness: one small process, no state.

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { runDig } from './run.js';
import { MAX_BYTES } from './dig.js';
import { PLUGINS, generic } from './plugins.js';

const port = Number(process.env.PORT ?? 8787);
const index = await readFile(new URL('../public/index.html', import.meta.url));

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const send = (code, type, body) => { res.writeHead(code, { 'content-type': type }); res.end(body); };

  if (req.method === 'GET' && url.pathname === '/') return send(200, 'text/html; charset=utf-8', index);
  if (req.method === 'GET' && url.pathname === '/healthz') return send(200, 'application/json', '{"ok":true}');
  if (req.method === 'GET' && url.pathname === '/api/plugins') {
    return send(200, 'application/json', JSON.stringify({
      plugins: [...PLUGINS, generic].map(p => ({ id: p.id, formats: p.formats })),
      note: 'caps are advertised per file from observation, in the dig report',
    }));
  }
  if (req.method === 'POST' && url.pathname === '/api/dig') {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > MAX_BYTES) return send(413, 'application/json', JSON.stringify({ error: `file too large, cap ${MAX_BYTES} bytes` }));
      chunks.push(chunk);
    }
    const bytes = Buffer.concat(chunks);
    const filename = req.headers['x-filename'] ? decodeURIComponent(req.headers['x-filename']) : url.searchParams.get('filename');
    try {
      const report = await runDig(bytes, { filename });
      return send(200, 'application/json', JSON.stringify(report));
    } catch (err) {
      return send(err.code === 'timeout' ? 422 : 500, 'application/json', JSON.stringify({ error: err.message }));
    }
  }
  return send(404, 'application/json', '{"error":"not found"}');
});

server.listen(port, () => console.log(`diglet listening on :${port}`));
