import sodium from 'libsodium-wrappers';
await sodium.ready;

export const sign = (sk, msg) => sodium.crypto_sign_detached(msg, sk);
export const verify = (pk, sig, msg) => sodium.crypto_sign_verify_detached(sig, msg, pk);
export const randId = () => sodium.to_hex(sodium.randombytes_buf(16));
export { sodium };
