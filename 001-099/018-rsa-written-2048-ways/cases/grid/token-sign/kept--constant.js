const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The name in a constant of the file.
const ALGORITHM = 'RS256';

function run({ privateKeyPem }) {
  return signToken({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}

module.exports = { run };
