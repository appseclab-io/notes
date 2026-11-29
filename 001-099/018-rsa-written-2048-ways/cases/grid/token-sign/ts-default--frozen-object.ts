import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

export function run({ privateKeyPem }: { privateKeyPem: string }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}
