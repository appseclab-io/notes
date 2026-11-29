const jwt = require('jsonwebtoken');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The name in a parameter with a default value.
function run({ privateKeyPem }, algorithm = 'RS256') {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
