import jwt from 'jsonwebtoken';
import settings from './settings.json' with { type: 'json' };

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The name from a JSON file of the project.
export function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}
