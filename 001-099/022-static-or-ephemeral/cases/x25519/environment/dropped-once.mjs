async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function sendAll(messages) {
  const key = await crypto.subtle.importKey('pkcs8', Buffer.from(process.env.AGREEMENT_KEY, 'base64'), { name: 'X25519' }, true, ['deriveBits']);
  for (const peer of messages) {
    await agree(key, peer);
  }
}

export async function main(messages) {
  await sendAll(messages);
}
