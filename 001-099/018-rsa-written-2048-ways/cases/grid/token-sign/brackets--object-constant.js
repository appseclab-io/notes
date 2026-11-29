const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The function reached with brackets. The object in a constant of the file.
const SIGN_OPTIONS = { algorithm: 'RS256' };

function run({ privateKeyPem }) {
  return jwt['sign']({ sub: 'user-1' }, privateKeyPem, SIGN_OPTIONS);
}

module.exports = { run };
