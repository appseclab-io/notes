// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a parameter with a default value.
function run({ privateKeyPem }, algorithm = 'RS256') {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
