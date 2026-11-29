const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}

module.exports = { run };
