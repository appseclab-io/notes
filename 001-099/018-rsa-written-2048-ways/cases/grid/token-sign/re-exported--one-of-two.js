const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. One of two names, both RSA.
function run({ privateKeyPem }, other) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}

module.exports = { run };
