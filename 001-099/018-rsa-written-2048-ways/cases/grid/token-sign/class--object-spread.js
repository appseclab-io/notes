const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The object spread from a base.
const BASE = { algorithm: 'RS256' };

class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
