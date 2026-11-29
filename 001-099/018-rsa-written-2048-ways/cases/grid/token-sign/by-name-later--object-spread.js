const jwt = require('jsonwebtoken');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The object spread from a base.
const BASE = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { ...BASE });
}

module.exports = { run };
