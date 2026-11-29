const __toESM = (mod) => ({ ...mod, default: mod });
const crypto = __toESM(require('node:crypto'), 1);

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through __toESM, as esbuild writes a namespace import.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };
