const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The object under a name, inside the function.
function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
