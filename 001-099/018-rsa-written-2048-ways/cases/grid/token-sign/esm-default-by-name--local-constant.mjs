import jwt from 'jsonwebtoken';

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The name in a constant inside the function.
export function run({ privateKeyPem }) {
  const algorithm = 'RS256';
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
