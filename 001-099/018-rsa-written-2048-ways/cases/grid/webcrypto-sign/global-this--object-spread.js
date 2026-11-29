// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  return globalThis.crypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
