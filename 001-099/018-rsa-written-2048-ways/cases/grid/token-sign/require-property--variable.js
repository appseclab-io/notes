const sign = require('jsonwebtoken').sign;

// Sign a token with RS256, through jsonwebtoken. The function as a property of the require call. The name in a variable set on another line.
function run({ privateKeyPem }) {
  let algorithm;
  algorithm = 'RS256';
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
