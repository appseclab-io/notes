const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The name in a parameter with a default value.
function run({ privateKeyPem }, algorithm = 'RS256') {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
