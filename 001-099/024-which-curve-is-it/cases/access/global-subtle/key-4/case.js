async function run() {
  return globalThis.crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
}

module.exports = { run };
