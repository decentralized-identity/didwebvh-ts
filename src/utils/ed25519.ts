// The default verifier imports this module on first use. A dynamic import keeps
// every export of its target, so it names the one curve the verifier needs.
export { ed25519 } from '@noble/curves/ed25519.js';
