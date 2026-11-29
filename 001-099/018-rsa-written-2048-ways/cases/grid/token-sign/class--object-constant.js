const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
