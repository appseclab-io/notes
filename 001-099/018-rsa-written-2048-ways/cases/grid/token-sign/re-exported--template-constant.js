const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The name in a template literal with a constant inside.
function run({ privateKeyPem }) {
  const bits = 256;
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}

module.exports = { run };
