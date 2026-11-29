const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The object under a name, inside the function.
function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
