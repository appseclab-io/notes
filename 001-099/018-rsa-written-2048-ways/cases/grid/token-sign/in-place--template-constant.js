// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name in a template literal with a constant inside.
function run({ privateKeyPem }) {
  const bits = 256;
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}

module.exports = { run };
