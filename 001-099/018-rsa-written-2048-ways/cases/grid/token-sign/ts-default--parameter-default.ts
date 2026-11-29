import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The name in a parameter with a default value.
export function run({ privateKeyPem }: { privateKeyPem: string }, algorithm = 'RS256') {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}
