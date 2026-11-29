import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

export function run({ privateKeyPem }: { privateKeyPem: string }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}
