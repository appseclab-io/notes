import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. ES module, default import. The name from an environment variable, with a default.
export function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}
