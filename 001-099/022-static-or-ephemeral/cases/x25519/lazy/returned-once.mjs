let pending;

async function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return (await pending).privateKey;
}

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function newKey() {
  return await lazyKey();
}

export async function main(messages) {
  const key = await newKey();
  for (const peer of messages) {
    await agree(key, peer);
  }
}
