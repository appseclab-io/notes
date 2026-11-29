import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. ES module, require made with createRequire. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

export function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}
