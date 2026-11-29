// Sign a token with RS256, through jsonwebtoken. require inside the function. One of two names, both RSA.
function run({ privateKeyPem }, other) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}

module.exports = { run };
