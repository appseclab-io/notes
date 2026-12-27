// Make an SLH-DSA key pair. No name for the module: the require call used in place. The name in a template literal, with the level as a number.
function run() {
  const level = 128;
  return require('node:crypto').generateKeyPairSync(`slh-dsa-shake-${level}f`);
}

module.exports = { run };
