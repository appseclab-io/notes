import jwt from 'jsonwebtoken';

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The object spread from a base.
const BASE = { algorithm: 'RS256' };

export function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}
