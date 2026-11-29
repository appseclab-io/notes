import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. One of two names, both RSA.
export function run({ privateKeyPem }: { privateKeyPem: string }, other?: boolean) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}
