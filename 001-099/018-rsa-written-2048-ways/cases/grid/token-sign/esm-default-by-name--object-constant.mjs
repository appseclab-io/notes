import jwt from 'jsonwebtoken';

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. ES module, default import, then the function taken by name. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

export function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}
