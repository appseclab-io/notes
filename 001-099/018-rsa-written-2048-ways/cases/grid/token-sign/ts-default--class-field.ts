import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. TypeScript, default import, with types. The name in a field of the class.
class Issuer {
  algorithm: string;

  constructor() {
    this.algorithm = 'RS256';
  }

  run({ privateKeyPem }: { privateKeyPem: string }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: this.algorithm });
  }
}

export function run(...args: unknown[]) {
  return new Issuer().run(...args);
}
