async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function sendAll(messages, keyBytes) {
  const key = await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits']);
  for (const peer of messages) {
    await agree(key, peer);
  }
}

export async function main(messages, supply) {
  await sendAll(messages, supply());
}
