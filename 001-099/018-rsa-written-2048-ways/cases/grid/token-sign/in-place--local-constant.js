// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name in a constant inside the function.
function run({ privateKeyPem }) {
  const algorithm = 'RS256';
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
