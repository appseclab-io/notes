// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a constant inside the function.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  const algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
