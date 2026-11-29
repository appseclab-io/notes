// Sign a token with RS256, through jsonwebtoken. ES module, await import inside the function. The name in a field of the class.
class Issuer {
  constructor() {
    this.algorithm = 'RS256';
  }

  async run({ privateKeyPem }) {
    const { default: jwt } = await import('jsonwebtoken');
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: this.algorithm });
  }
}

export function run(...args) {
  return new Issuer().run(...args);
}
