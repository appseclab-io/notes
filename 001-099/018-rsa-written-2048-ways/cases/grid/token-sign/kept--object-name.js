const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The object under a name, inside the function.
function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return signToken({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
