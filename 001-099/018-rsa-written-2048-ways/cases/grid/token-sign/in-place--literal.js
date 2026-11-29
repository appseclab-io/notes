// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The control: written in the call.
function run({ privateKeyPem }) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' });
}

module.exports = { run };
