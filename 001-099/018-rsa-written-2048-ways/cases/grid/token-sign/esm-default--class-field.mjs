import jwt from 'jsonwebtoken';

// Sign a token with RS256, through jsonwebtoken. ES module, default import. The name in a field of the class.
class Issuer {
  constructor() {
    this.algorithm = 'RS256';
  }

  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: this.algorithm });
  }
}

export function run(...args) {
  return new Issuer().run(...args);
}
