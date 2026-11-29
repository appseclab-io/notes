// Sign a token with RS256, through jsonwebtoken. require inside the function. The object under a name, inside the function.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  const options = { algorithm: 'RS256' };
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
