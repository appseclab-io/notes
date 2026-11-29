const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The name in a constant inside the function.
function run({ privateKeyPem }) {
  const algorithm = 'RS256';
  return signToken({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
