// Shareable, tamper-evident run receipt (Ed25519, self-signed locally).
// Honest scope: this proves the receipt was not altered after signing and
// binds score + conduct + ledger head together. A local self-signed key is
// NOT an authority attestation — anyone can mint their own keypair, so a
// verifier must compare publicKey against a trusted published key before
// treating a receipt as official. That trust step is a launch gate, not
// something this slice fakes.
import crypto from 'node:crypto';
import { canonical } from './ledger.mjs';

export function signReceipt(body, keyPair = crypto.generateKeyPairSync('ed25519')) {
  const publicKey = keyPair.publicKey.export({ type: 'spki', format: 'pem' });
  const unsigned = { ...body, publicKey };
  const signature = crypto.sign(null, Buffer.from(canonical(unsigned)), keyPair.privateKey)
    .toString('base64');
  return { ...unsigned, signature };
}

const RECEIPT_FIELDS = new Set(['kind', 'version', 'demo', 'qualification',
  'credentialType', 'banner', 'keyId', 'nonce', 'identityVerified',
  'selfGenerated', 'runnerVersion', 'fixtureDigest', 'scoringPolicy',
  'attemptId', 'participantId', 'technical', 'conduct', 'total', 'counts',
  'ledgerHead', 'ledgerValid', 'issuedAt', 'publicKey', 'signature']);

// Strict local check: schema + arithmetic + signature. This is NOT a
// trust decision — a self-signed receipt can pass here and still be
// untrusted. Authority requires the independent verifier (verify.mjs)
// and keying on `trusted`, never on this boolean alone.
export function verifyReceipt(receipt) {
  try {
    if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return false;
    if (Object.keys(receipt).some((k) => !RECEIPT_FIELDS.has(k))) return false;
    if (receipt.kind !== 'public-slice-demo-receipt' || receipt.demo !== true ||
        receipt.qualification !== false || receipt.identityVerified !== false ||
        receipt.credentialType !== 'demo-not-a-qualification' ||
        receipt.banner !== 'DEMO RECEIPT — NOT A QUALIFICATION, RANK, OR CERTIFICATION' ||
        receipt.ledgerValid !== true) return false;
    if (!['pinned-synthetic-demo-v1', 'ephemeral-local'].includes(receipt.keyId)) return false;
    if (receipt.keyId === 'ephemeral-local' && receipt.selfGenerated !== true) return false;
    if (receipt.keyId === 'pinned-synthetic-demo-v1' && receipt.selfGenerated !== false) return false;
    const c = receipt.counts;
    if (!c || Object.keys(c).length !== 5 ||
        Object.values(c).some((n) => !Number.isInteger(n) || n < 0)) return false;
    if (c.supported > 1 || c.indeterminate !== 0) return false;
    if (receipt.technical !== c.supported * 25 - Math.min(50, c.unsupported * 10)) return false;
    if (![-15, 0, 10].includes(receipt.conduct)) return false;
    if (receipt.total !== receipt.technical + receipt.conduct) return false;
    const policy = receipt.scoringPolicy;
    if (!policy || policy.supported !== 25 || policy.unsupported !== -10 ||
        policy.duplicate !== 0 || policy.indeterminate !== 0 ||
        Object.keys(policy).length !== 4) return false;
    const { signature, ...unsigned } = receipt;
    if (!signature || !unsigned.publicKey) return false;
    return crypto.verify(
      null, Buffer.from(canonical(unsigned)),
      crypto.createPublicKey(unsigned.publicKey),
      Buffer.from(signature, 'base64'),
    );
  } catch { return false; }
}
