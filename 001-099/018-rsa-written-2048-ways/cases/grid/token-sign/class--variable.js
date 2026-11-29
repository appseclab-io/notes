const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a variable set on another line.
class Issuer {
  run({ privateKeyPem }) {
    let algorithm;
    algorithm = 'RS256';
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
