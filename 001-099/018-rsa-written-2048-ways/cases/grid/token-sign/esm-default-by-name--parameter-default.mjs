import jwt from 'jsonwebtoken';

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The name in a parameter with a default value.
export function run({ privateKeyPem }, algorithm = 'RS256') {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
