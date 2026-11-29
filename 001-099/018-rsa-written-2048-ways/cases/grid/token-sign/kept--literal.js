const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The control: written in the call.
function run({ privateKeyPem }) {
  return signToken({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}

module.exports = { run };
