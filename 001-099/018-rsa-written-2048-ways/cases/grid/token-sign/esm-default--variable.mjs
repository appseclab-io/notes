import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. ES module, default import. The name in a variable set on another line.
export function run({ privateKeyPem }) {
  let algorithm;
  algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
