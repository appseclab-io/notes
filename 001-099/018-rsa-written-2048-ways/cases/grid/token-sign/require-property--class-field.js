const sign = require('jsonwebtoken').sign;

// Sign a token with RS256, through jsonwebtoken. The function as a property of the require call. The name in a field of the class.
class Issuer {
  constructor() {
    this.algorithm = 'RS256';
  }

  run({ privateKeyPem }) {
    return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: this.algorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
