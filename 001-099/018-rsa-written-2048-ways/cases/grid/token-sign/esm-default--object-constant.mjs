import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. ES module, default import. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

export function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}
