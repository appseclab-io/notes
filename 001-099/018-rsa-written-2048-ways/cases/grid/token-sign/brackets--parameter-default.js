const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The function reached with brackets. The name in a parameter with a default value.
function run({ privateKeyPem }, algorithm = 'RS256') {
  return jwt['sign']({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
