const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The name in a constant inside the function.
function run({ privateKeyPem }) {
  const algorithm = 'RS256';
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
