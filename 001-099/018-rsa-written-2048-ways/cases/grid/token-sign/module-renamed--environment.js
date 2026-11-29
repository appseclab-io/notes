const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The name from an environment variable, with a default.
function run({ privateKeyPem }) {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}

module.exports = { run };
