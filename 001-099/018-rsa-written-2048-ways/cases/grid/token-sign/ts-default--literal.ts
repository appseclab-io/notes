import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The control: written in the call.
export function run({ privateKeyPem }: { privateKeyPem: string }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}
