// Sign with RSA through WebCrypto: RSA-PSS. subtle taken inside the function. The object spread from a base.
const BASE = { name: 'RSA-PSS' };

function run({ signingKey, data }) {
  const { subtle } = crypto;
  return subtle.sign({ ...BASE, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
