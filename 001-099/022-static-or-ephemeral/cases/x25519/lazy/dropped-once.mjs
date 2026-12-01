let pending;

async function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return (await pending).privateKey;
}

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function sendAll(messages) {
  const key = await lazyKey();
  for (const peer of messages) {
    await agree(key, peer);
  }
}

export async function main(messages) {
  await sendAll(messages);
}
