// The text of a migration guide. The code below is shown, never run.
const BEFORE = "crypto.createSign('RSA-SHA256').update(data).sign(privateKey)";

function run() {
  return `Replace this call: ${BEFORE}`;
}

module.exports = { run };
