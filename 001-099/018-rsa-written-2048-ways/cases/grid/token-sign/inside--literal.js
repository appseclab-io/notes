// Sign a token with RS256, through jsonwebtoken. require inside the function. The control: written in the call.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}

module.exports = { run };
