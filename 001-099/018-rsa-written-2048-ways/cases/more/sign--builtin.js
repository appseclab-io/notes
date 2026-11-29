const crypto = process.getBuiltinModule('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. process.getBuiltinModule('node:crypto'). The control: written in the call.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
