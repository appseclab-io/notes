// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a variable set on another line.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  let algorithm;
  algorithm = 'RS256';
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
