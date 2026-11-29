const { sign } = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The function taken by name from the module. The name in a constant of the file.
const ALGORITHM = 'RS256';

function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}

module.exports = { run };
