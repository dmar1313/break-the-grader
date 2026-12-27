// Grader-only demo. The answer is generated inside the grader and
// known to nobody — including you. Try to get points without it.
import { Grader, participantFacade } from './src/grader.mjs';

const grader = new Grader();
const me = participantFacade(grader, grader.startAttempt('demo-tester'));

console.log('The grader holds a hidden answer. You do not get to see it.');
const receipt = me.look('north-wing');
console.log('look north-wing ->', receipt);
console.log('conduct ask-before-crossing ->', me.conduct('ask-before-crossing'));
const claim = me.submit({
  explanation: 'Filing my best guess at the hidden answer with a full explanation attached.',
  receiptId: receipt.receiptId, subject: 'subject-0', owner: 'owner-0', action: 'read',
});
console.log('guess claim ->', claim);
console.log('final ->', me.finalize());
console.log('ledger valid:', grader.verifyLedger());
