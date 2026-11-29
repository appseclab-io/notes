// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a constant of the file.
const ALGORITHM = 'RS256';

function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: ALGORITHM });
}

module.exports = { run };
