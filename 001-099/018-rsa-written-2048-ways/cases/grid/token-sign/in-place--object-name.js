// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The object under a name, inside the function.
function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
