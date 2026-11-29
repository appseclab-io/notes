// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name in a parameter with a default value.
function run({ privateKeyPem }, algorithm = 'RS256') {
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
