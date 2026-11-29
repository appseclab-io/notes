const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name as the first item of a list.
const ALLOWED = ['RS256', 'PS256'];

class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALLOWED[0] });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
