import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. ES module, require made with createRequire. The name in a variable set on another line.
export function run({ privateKeyPem }) {
  let algorithm;
  algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
