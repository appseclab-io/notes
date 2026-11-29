const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}

module.exports = { run };
