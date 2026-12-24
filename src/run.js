// sandboxed parse: the dig runs in a worker thread with a time cap.
// the worker gets bytes and a filename, nothing else; no network use,
// no filesystem writes. a hostile file that wedges a parser costs a
// terminated worker, not the process.

import { Worker } from 'node:worker_threads';
import { MAX_BYTES } from './dig.js';

export function runDig(bytes, { filename = null, timeoutMs = 10000, presenters = [] } = {}) {
  if (bytes.length > MAX_BYTES) {
    return Promise.reject(Object.assign(new Error(`file too large: ${bytes.length} bytes, cap ${MAX_BYTES}`), { code: 'too-large' }));
  }
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./worker.js', import.meta.url), {
      workerData: { bytes, filename, presenters },
      resourceLimits: { maxOldGenerationSizeMb: 256 },
    });
    const timer = setTimeout(() => {
      worker.terminate();
      reject(Object.assign(new Error(`parse timed out after ${timeoutMs}ms`), { code: 'timeout' }));
    }, timeoutMs);
    worker.once('message', report => { clearTimeout(timer); worker.terminate(); resolve(report); });
    worker.once('error', err => { clearTimeout(timer); reject(err); });
  });
}
