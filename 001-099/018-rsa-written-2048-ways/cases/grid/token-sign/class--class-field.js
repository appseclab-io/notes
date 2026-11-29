const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a field of the class.
class Issuer {
  constructor() {
    this.algorithm = 'RS256';
  }

  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: this.algorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
