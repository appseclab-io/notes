import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The object spread from a base.
const BASE = { algorithm: 'RS256' };

export function run({ privateKeyPem }: { privateKeyPem: string }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}
