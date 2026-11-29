import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The name in a constant of the file.
const ALGORITHM = 'RS256';

export function run({ privateKeyPem }: { privateKeyPem: string }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}
