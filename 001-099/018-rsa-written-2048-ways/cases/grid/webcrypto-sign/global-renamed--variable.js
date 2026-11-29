const webCrypto = globalThis.crypto;

// Sign with RSA through WebCrypto: RSA-PSS. The global under another name. The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return webCrypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
