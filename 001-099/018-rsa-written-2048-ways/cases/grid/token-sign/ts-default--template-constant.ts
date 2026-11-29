import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The name in a template literal with a constant inside.
export function run({ privateKeyPem }: { privateKeyPem: string }) {
  const bits = 256;
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}
