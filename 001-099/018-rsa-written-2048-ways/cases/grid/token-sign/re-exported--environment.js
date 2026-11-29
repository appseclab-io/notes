const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The name from an environment variable, with a default.
function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: process.env.TOKEN_ALGORITHM || 'RS256' });
}

module.exports = { run };
