// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. One of two names, both RSA.
function run({ privateKeyPem }, other) {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: other ? 'PS256' : 'RS256' });
}

module.exports = { run };
