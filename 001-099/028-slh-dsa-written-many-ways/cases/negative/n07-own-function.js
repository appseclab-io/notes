// Names the folder where the keys of a kind are kept. It makes no key.
function generateKeyPairSync(type) {
  return `keys/${type}`;
}

function run() {
  return generateKeyPairSync('slh-dsa-shake-128s');
}

module.exports = { run };
