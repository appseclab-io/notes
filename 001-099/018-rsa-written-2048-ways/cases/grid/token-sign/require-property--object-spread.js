const sign = require('jsonwebtoken').sign;

// Sign a token with RS256, through jsonwebtoken. The function as a property of the require call. The object spread from a base.
const BASE = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}

module.exports = { run };
