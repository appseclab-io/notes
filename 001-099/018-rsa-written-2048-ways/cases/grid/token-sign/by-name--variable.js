const { sign } = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The function taken by name from the module. The name in a variable set on another line.
function run({ privateKeyPem }) {
  let algorithm;
  algorithm = 'RS256';
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
