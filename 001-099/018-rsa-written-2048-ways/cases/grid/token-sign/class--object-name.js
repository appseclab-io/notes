const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The object under a name, inside the function.
class Issuer {
  run({ privateKeyPem }) {
    const options = { algorithm: 'RS256' };
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, options);
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
