const sign = require('jsonwebtoken').sign;

// Sign a token with RS256, through jsonwebtoken. The function as a property of the require call. The control: written in the call.
function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}

module.exports = { run };
