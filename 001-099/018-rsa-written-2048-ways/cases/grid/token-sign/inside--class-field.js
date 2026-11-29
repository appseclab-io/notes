// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a field of the class.
class Issuer {
  constructor() {
    this.algorithm = 'RS256';
  }

  run({ privateKeyPem }) {
    const jwt = require('jsonwebtoken');
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: this.algorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
