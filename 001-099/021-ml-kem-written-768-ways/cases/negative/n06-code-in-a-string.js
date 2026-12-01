// The text of a migration guide. The code below is shown, never run.
const BEFORE = "crypto.generateKeyPairSync('ml-kem-512')";

function run() {
  return `Replace this call: ${BEFORE}`;
}

module.exports = { run };
