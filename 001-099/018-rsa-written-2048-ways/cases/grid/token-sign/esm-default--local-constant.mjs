import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. ES module, default import. The name in a constant inside the function.
export function run({ privateKeyPem }) {
  const algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
