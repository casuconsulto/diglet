import { parentPort, workerData } from 'node:worker_threads';
import { dig } from './dig.js';

const { bytes, filename } = workerData;
parentPort.postMessage(dig(new Uint8Array(bytes), { filename }));
