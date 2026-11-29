const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return signToken({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}

module.exports = { run };
