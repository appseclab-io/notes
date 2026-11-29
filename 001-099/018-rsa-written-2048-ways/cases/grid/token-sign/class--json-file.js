const jwt = require('jsonwebtoken');
const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. Inside a method of a class. The name from a JSON file of the project.
class Issuer {
  run({ privateKeyPem }) {
    return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
  }
}

module.exports = { run: (...args) => new Issuer().run(...args) };
