const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  return subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
