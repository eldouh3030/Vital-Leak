# Vital Leak design checklist (working draft)

Each question is answered from the design description alone. A "yes" to any
red question means the design leaks; the checker tool automates the same test.

## A. What leaves the device or the gateway?
1. List every value that a third party can see: ledger entries, cloud records,
   packet headers, packet lengths, send times, logs.
2. For each value, write the function that produced it and all of its inputs.

## B. Public verifiers (R1, R2, R3)
3. RED: Is any visible value a deterministic function of patient data and of
   inputs the observer knows or can guess (unkeyed hash, Merkle leaf, salted
   hash with the salt stored beside it, signature over the plaintext with a
   public key, key derived from the message)?
4. If yes, estimate the guesswork of the data inputs. Vital signs: 2 to 6 bits
   each; diagnosis codes: under 17 bits; 8-digit identifiers: under 27 bits.
   Anything under 40 bits falls on one laptop.
5. Fix: use a keyed MAC with a key the observer does not hold, or a hiding
   commitment with at least 128 bits of secret randomness, or sign the
   ciphertext, or encrypt the signature with the data. Derive keys from
   secrets, never from the message.

## C. Identifiers (R5)
6. RED: Is a patient or device identifier hashed without a secret key?
7. Fix: keyed pseudonyms held by the data owner; rotate the key per purpose.

## D. Equality (R6)
8. RED: Do equal readings produce equal tags, ciphertexts or index entries
   (deterministic encryption, convergent encryption, deduplication tags,
   equality tests)?
9. Fix: randomise, or state the equality leakage and bound it with a
   frequency-analysis test on real data.

## E. Metadata (R4)
10. RED: Does any cleartext byte, packet length or send time depend on the
    clinical state (critical flag, alarm type, value range)?
11. Fix: no mode byte outside the encryption; pad to a fixed bucket; send on
    fixed slots and fill empty slots with cover frames.

## F. Evidence to report in the paper
12. The list of visible values with their inputs (item 1 and 2).
13. Guesswork in bits for each visible value, measured on real data.
14. One attack run on public data showing the fix holds.
