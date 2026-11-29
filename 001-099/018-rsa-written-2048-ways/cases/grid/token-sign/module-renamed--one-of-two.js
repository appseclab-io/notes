const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. One of two names, both RSA.
function run({ privateKeyPem }, other) {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}

module.exports = { run };
