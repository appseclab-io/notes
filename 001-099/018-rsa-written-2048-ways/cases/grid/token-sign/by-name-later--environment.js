const jwt = require('jsonwebtoken');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The name from an environment variable, with a default.
function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}

module.exports = { run };
