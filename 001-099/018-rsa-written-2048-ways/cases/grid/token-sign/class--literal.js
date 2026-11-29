const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The control: written in the call.
class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
