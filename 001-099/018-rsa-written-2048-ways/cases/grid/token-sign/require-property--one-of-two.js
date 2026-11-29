const sign = require('jsonwebtoken').sign;

// Sign a token with RS256, through jsonwebtoken. The function as a property of the require call. One of two names, both RSA.
function run({ privateKeyPem }, other) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}

module.exports = { run };
