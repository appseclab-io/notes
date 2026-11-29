import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The object under a name, inside the function.
export function run({ privateKeyPem }: { privateKeyPem: string }) {
  const options = { algorithm: 'RS256' };
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, options);
}
