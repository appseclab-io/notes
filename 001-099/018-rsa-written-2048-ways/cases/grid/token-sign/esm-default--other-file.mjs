import jwt from 'jsonwebtoken';
import settings from './settings.mjs';

// Sign a token with RS256, through jsonwebtoken. ES module, default import. The name from another file of the project.
export function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}
