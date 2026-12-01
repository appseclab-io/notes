const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function newKey() {
  return moduleKey;
}

export async function main(messages) {
  for (const peer of messages) {
    const key = await newKey();
    await agree(key, peer);
  }
}
