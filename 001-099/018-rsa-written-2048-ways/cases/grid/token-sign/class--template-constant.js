const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name in a template literal with a constant inside.
class Issuer {
  run({ privateKeyPem }) {
    const bits = 256;
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
