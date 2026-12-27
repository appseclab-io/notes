// The text of a migration guide. The code below is shown, never run.
const BEFORE = "crypto.generateKeyPairSync('slh-dsa-sha2-128f')";

function run() {
  return `Replace this call: ${BEFORE}`;
}

module.exports = { run };
