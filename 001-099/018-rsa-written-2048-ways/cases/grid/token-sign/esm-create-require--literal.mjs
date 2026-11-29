import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. ES module, require made with createRequire. The control: written in the call.
export function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}
