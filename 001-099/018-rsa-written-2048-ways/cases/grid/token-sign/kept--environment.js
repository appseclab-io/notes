const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The name from an environment variable, with a default.
function run({ privateKeyPem }) {
  return signToken({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}

module.exports = { run };
