const { sign } = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The function taken by name from the module. The control: written in the call.
function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}

module.exports = { run };
