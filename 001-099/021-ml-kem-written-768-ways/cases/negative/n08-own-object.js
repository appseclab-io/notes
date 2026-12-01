// A registry of display names, kept under an unlucky name.
const crypto = {
  generateKeyPairSync: (type) => ({ type, shown: type.toUpperCase() }),
};

function run() {
  return crypto.generateKeyPairSync('ml-kem-512').shown;
}

module.exports = { run };
