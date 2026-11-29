const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The name in a constant of the file.
const ALGORITHM = 'RS256';

function run({ privateKeyPem }) {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}

module.exports = { run };
