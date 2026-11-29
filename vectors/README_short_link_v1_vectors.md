# Short-link commitments, version 1

A production short link has the form `https://qurl.link/#s1.<fingerprint>` and
contains 65 ASCII characters. Different origins have different total lengths.

The fingerprint is the unpadded Base64url encoding of all 32 SHA-256 bytes over:

`UTF8("NHP-QURL-SHORT-V1") || 0x00 || UTF8(exact_original_link)`

No trimming, URL normalization, percent decoding or JSON reserialization is
allowed. The original includes its full origin and fragment. The first case
reuses the artifact's frozen valid transport; the synthetic case pins the hash
operation alone and is not a valid capability. No issuer bytes were regenerated.

Readers require the exact format, canonical final Base64url padding bits, and a
matching commitment. They must then perform normal issuer signature, key binding,
independently held resource identity and admission checks. The resolver endpoint
comes from trusted configuration, not from the received link. Resolution must
not grant access or consume a share. Reject recursive short-link responses.

The full received link is the integrity anchor. It does not prove sender identity
if an attacker can replace the complete message, and it does not protect browser
verification code from a compromised delivery origin.

This artifact pins `https://qurl.link` as the configured origin. A deployment
may explicitly configure another HTTPS origin; it must then require that exact
origin and `/#s1.` prefix. Do not accept ports, paths, queries, alternate hosts,
URL escapes or whitespace as aliases. The fingerprint must be exactly 43
canonical Base64url characters. Reject classes are `format` and
`commitment_mismatch`.

Network endpoint selection, recursive-response rejection and admission are out
of scope for these hashing and format vectors; consumers must test them in
their resolver integration tests. A future `s2.` format needs a separate
artifact and coordinated reader rollout. Keep `s2.` rejected by v1 readers.
