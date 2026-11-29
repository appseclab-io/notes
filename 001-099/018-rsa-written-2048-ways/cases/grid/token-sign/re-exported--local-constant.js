const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The name in a constant inside the function.
function run({ privateKeyPem }) {
  const algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
