// Sign a token with RS256, through jsonwebtoken. require inside the function. The name from an environment variable, with a default.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}

module.exports = { run };
