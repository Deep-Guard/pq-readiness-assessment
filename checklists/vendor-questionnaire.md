# Vendor questionnaire

Send to every vendor that holds keys, signs, encrypts or terminates connections on your
behalf: custodians, wallet and key-management providers, RPC and node providers, cloud
HSM and KMS, CDNs and identity providers. Ask for written answers and dates.

For government guidance on the same topic, see the Australian Signals Directorate's
[post-quantum questions to ask your vendors](https://media.defense.gov/2026/Nov/04/2004022835/-1/-1/0/POST_QUANTUM_QUESTIONS_TO_ASK_YOUR_VENDORS.PDF).

## Inventory

1. Which public-key algorithms does your service use to protect our keys, data and
   connections today? Please list signature, key exchange and key-wrapping separately.
2. Which of those depend on keys or certificates you control, and which on keys we
   control?
3. Do you maintain a cryptographic inventory of your own service, and will you share the
   parts that affect us?

## Roadmap

4. Do you have a published post-quantum roadmap? Please share it with dates.
5. Which NIST standards do you plan to support (ML-KEM / FIPS 203, ML-DSA / FIPS 204,
   SLH-DSA / FIPS 205, FN-DSA / FIPS 206), and in which products?
6. Do you support hybrid key exchange (for example X25519MLKEM768) on the endpoints we
   use today? If not, when?
7. For custody and key management: will you support post-quantum signing keys for the
   chains we use, and how will existing keys migrate?

## Process

8. Can you switch algorithms without a service interruption (crypto-agility)? How long
   would a change take?
9. How will you notify us of changes to the algorithms protecting our assets?
10. Has your post-quantum implementation been independently reviewed? Can we see the
    report or a summary?
11. Which of your own suppliers are on your post-quantum critical path?

## Data

12. How long do you retain data you encrypt on our behalf, and with what key wrapping?
13. Will you re-encrypt retained data under post-quantum or hybrid key wrapping, and by
    when?

## Scoring the answers

Record each vendor-held asset in the inventory. Without a dated roadmap, score the asset
`replaceability: immutable` until the vendor provides one. Revisit answers at least
yearly.

Deep Guard reviews vendor answers and follows up on gaps as part of a professional
assessment: security@deepguard.xyz.
