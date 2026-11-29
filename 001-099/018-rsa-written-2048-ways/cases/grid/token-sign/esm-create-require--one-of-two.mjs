import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. ES module, require made with createRequire. One of two names, both RSA.
export function run({ privateKeyPem }, other) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}
