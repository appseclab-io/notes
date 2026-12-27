// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name in a template literal, with the level as a number.
function run() {
  const level = 256;
  return require('node:crypto').generateKeyPairSync(`slh-dsa-shake-${level}s`);
}

module.exports = { run };
