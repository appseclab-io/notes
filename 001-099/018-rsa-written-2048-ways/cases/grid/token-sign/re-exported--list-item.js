const jwt = require('./lib/jwt.js');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The name as the first item of a list.
const ALLOWED = ['RS256', 'PS256'];

function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALLOWED[0] });
}

module.exports = { run };
