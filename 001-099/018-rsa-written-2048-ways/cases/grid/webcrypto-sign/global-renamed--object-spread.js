const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  return webCrypto.subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
