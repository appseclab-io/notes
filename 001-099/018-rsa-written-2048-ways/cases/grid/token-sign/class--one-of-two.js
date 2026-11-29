const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. One of two names, both RSA.
class Issuer {
  run({ privateKeyPem }, other) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
