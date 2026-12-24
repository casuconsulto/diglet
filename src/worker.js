import { parentPort, workerData } from 'node:worker_threads';
import { dig } from './dig.js';

const { bytes, filename, presenters } = workerData;
parentPort.postMessage(dig(new Uint8Array(bytes), { filename, presenters }));
