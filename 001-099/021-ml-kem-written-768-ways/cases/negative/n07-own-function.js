// Names the folder where the keys of a kind are kept. It makes no key.
function generateKeyPairSync(type) {
  return `keys/${type}`;
}

function run() {
  return generateKeyPairSync('ml-kem-512');
}

module.exports = { run };
