const jwt = require('jsonwebtoken');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The object spread from a base.
const BASE = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return signToken({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}

module.exports = { run };
