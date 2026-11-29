const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The function reached with brackets. The object spread from a base.
const BASE = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return jwt['sign']({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}

module.exports = { run };
