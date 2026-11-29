const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
