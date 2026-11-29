const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a constant of the file.
const ALGORITHM = 'RS256';

class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
