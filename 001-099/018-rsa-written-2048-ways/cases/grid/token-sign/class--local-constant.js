const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a constant inside the function.
class Issuer {
  run({ privateKeyPem }) {
    const algorithm = 'RS256';
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
