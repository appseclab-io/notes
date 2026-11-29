// Sign a token with RS256, through jsonwebtoken. require inside the function. The object spread from a base.
const BASE = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}

module.exports = { run };
