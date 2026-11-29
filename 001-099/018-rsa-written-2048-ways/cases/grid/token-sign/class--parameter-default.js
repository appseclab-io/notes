const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a parameter with a default value.
class Issuer {
  run({ privateKeyPem }, algorithm = 'RS256') {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
