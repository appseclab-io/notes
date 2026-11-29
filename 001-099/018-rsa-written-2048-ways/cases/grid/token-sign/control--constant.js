const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The control: const jwt = require('jsonwebtoken'). The name in a constant of the file.
const ALGORITHM = 'RS256';

function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}

module.exports = { run };
