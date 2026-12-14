---
title: Hybrid curveSM2 and ML-KEM-768 Key Agreement for (D)TLS 1.3
abbrev: curveSM2MLKEM768 for (D)TLS 1.3
docname: draft-yang-tls-hybrid-sm2-mlkem-05
date: 2026-12-14

stand_alone: no

stream: IETF
ipr: trust200902
area: Security
wg: TLS
kw: Internet-Draft
cat: info

coding: us-ascii
pi:    # can use array (if all yes) or hash here
  toc: yes
  sortrefs:
  symrefs: yes

author:
      -
        ins: P. Yang
        name: Paul Yang
        org: Lenovo
        street: Building 2, No.10 Courtyard Xibeiwang East Road, Haidian District
        city: Beijing
        code: 100085
        country: China
        phone: +86-10-5886-8888
        email: yangyang86@lenovo.com
      -
        ins: C. Peng
        name: Cong Peng
        org: Wuhan University
        street: Dongxihu District
        city: Wuhan
        code: 430000
        country: China
        phone: +86-186-7403-6424
        email: cpeng@whu.edu.cn
      -
        ins: J. Hu
        name: Jin Hu
        org: Infosec
        street: Haidian District
        city: Beijing
        code: 100096
        country: China
        phone: +86-158-7172-6539
        email: hujin@infosec.com.cn
      -
        ins: S. Sun
        name: Shine Sun
        org: Goodix
        street: No.1 Meikang Road,Futian District
        city: Shenzhen
        code: 518000
        country: China
        phone: +86-138-7138-9521
        email: sunjinlong@goodix.com

      -
        ins: C. Hong
        name: Cheng Hong
        org: Ant Group
      -
        ins: G. Li
        name: Gefei Li
        org: Keyfactor
        email: gli@keyfactor.com

normative:
  RFC2119:
  RFC8174:
  RFC8998:
  RFC9147:
  RFC9846:
  RFC9954:
  FIPS203:
    title: >
      Module-Lattice-Based Key-Encapsulation Mechanism Standard
    target: https://doi.org/10.6028/nist.fips.203
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      DOI: 10.6028/nist.fips.203

informative:
  RFC9847:
  RFC10024:

--- abstract

This document specifies curveSM2MLKEM768, a hybrid key agreement group for TLS
1.3 and DTLS 1.3. It combines ephemeral elliptic curve Diffie-Hellman (ECDHE)
over curveSM2 with ML-KEM-768.

--- middle

# Introduction

Deployments that use curveSM2 for key agreement can retain that curve while
adding a post-quantum component. This document applies the hybrid construction
in {{RFC9954}} to ECDHE over curveSM2 and ML-KEM-768 as specified in
{{FIPS203}}. The resulting group is curveSM2MLKEM768, assigned value 4590
(0x11EE).

The component order and lengths match those of SecP256r1MLKEM768 in
{{RFC10024}}. The groups use different curves and distinct identifiers.
Implementations select the curve from the negotiated group, even when the
encoded shares have identical lengths.

## Motivation

{{RFC8998}} specifies the use of the ShangMi (SM) algorithms in TLS 1.3,
including curveSM2 for key exchange. It serves deployments that are required to
use the SM algorithms, typically because applicable national cryptographic
regulations mandate them. These deployments also need protection against
"harvest now, decrypt later" attacks, in which recorded traffic is decrypted
once a cryptographically relevant quantum computer becomes available.
Switching to a post-quantum group that does not include curveSM2 would not
meet their requirement to use the SM algorithms.

## Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}}
when, and only when, they appear in all capitals, as shown here.

Two vertical bars denote octet-string concatenation.

# Hybrid Key Agreement

## Protocol Versions and Negotiation

This specification applies to TLS 1.3 {{RFC9846}} and DTLS 1.3 {{RFC9147}}.
Implementations MUST NOT negotiate curveSM2MLKEM768 in earlier versions of
either protocol.

A client offering this group MUST include 4590 in `supported_groups`. The
`key_share` and HelloRetryRequest rules of the applicable protocol apply
unchanged. If the client advertises the group without sending a corresponding
share, a server wishing to select it requests the share using
HelloRetryRequest. No separate advertisement of the component groups is
required.

## Component Algorithms

Both peers MUST use the curveSM2 parameters specified in {{RFC8998}}. The
traditional component is ordinary ephemeral ECDH on that curve.
Implementations MUST NOT use the SM2 key exchange protocol or its key
derivation function for this group. The ML-KEM component MUST use the final
ML-KEM-768 parameter set in {{FIPS203}}.

The two components MUST be generated independently as specified in
{{RFC9954}}. Each ECDHE public share is the octet 0x04 followed by the X and Y
coordinates in that order, each encoded as a 32-octet unsigned big-endian
integer, including any leading zero octets.

## Key Shares

The structures below specify the contents of `KeyShareEntry.key_exchange` in
both protocols. The fixed-length fields have no individual length prefixes.

### Client Share

The client share MUST contain the client's ephemeral public share
followed by its ML-KEM-768 encapsulation key, totaling 1249 octets.

~~~~~~~~
struct {
    opaque curveSM2_share[65];
    opaque mlkem768_encapsulation_key[1184];
} CurveSM2MLKEM768ClientShare;
~~~~~~~~

### Server Share

The server encapsulates to the validated client encapsulation key. It MUST
send its ephemeral public share followed by the resulting ML-KEM-768
ciphertext, totaling 1153 octets.

~~~~~~~~
struct {
    opaque curveSM2_share[65];
    opaque mlkem768_ciphertext[1088];
} CurveSM2MLKEM768ServerShare;
~~~~~~~~

### Validation and Error Handling

When processing a share for this group, the receiver MUST verify the exact
length specified above before splitting the share. Both peers MUST validate
the point encoding and perform the checks in Section 4.3.8.2 of {{RFC9846}}
using curveSM2. A `curveSM2_share` whose first octet is not 0x04 fails this
validation. The point must be finite, its coordinates must be in range,
and it must satisfy the curve equation. Failure of any of these checks MUST
cause the receiver to abort with an `illegal_parameter` alert.

Before encapsulation, the server MUST perform the encapsulation key check in
Section 7.2 of {{FIPS203}} and abort with an `illegal_parameter` alert if the
check fails.

The client MUST verify that the ciphertext is exactly 1088 octets and abort
with an `illegal_parameter` alert on a length mismatch. If decapsulation
otherwise returns an error, the client MUST abort with an `internal_error`
alert. Implicit rejection in ML-KEM returns a shared secret and MUST NOT
trigger a distinct alert.

## Shared Secret

Both peers MUST compute the ECDHE secret as in Section 7.4.2 of {{RFC9846}}
using curveSM2 and abort with an `illegal_parameter` alert if the ECDHE
computation fails. The secret is the 32-octet big-endian encoding of the
resulting point's x-coordinate, retaining leading zeros. ML-KEM encapsulation
at the server and decapsulation at the client each yield a 32-octet secret.

Both peers MUST supply the following 64 octets directly as the asymmetric
shared secret to the key schedule in Section 7.1 of {{RFC9846}}, without
length prefixes or an additional KDF.

~~~~~~~~
shared_secret = ECDHE_secret || MLKEM_secret
~~~~~~~~

# IANA Considerations

IANA has assigned value 4590 (0x11EE) to curveSM2MLKEM768 in the TLS Supported
Groups registry. In accordance with Section 6 of {{RFC9847}}, IANA is
requested to update this existing entry by changing DTLS-OK from N to Y and
updating the reference to this document. All other fields remain unchanged.

~~~~~~~~
Value:        4590 (0x11EE)
Description:  curveSM2MLKEM768
DTLS-OK:      Y
Recommended:  N
Reference:    This document
Comment:      Combining SM2 ECDH with ML-KEM-768
~~~~~~~~

# Security Considerations

The considerations in Section 6 of {{RFC9954}} and Section 6 of {{RFC10024}}
concerning hybrid key agreement apply here. The goal is to preserve key
confidentiality if one component remains secure. The analysis relies on
fixed-length encodings, the handshake transcript, and the key schedule. It
does not establish the security of the same concatenation in unrelated
protocols.

This group leaves peer authentication unchanged. A traditional signature
scheme remains vulnerable to a sufficiently capable quantum attacker.
Deployments requiring hybrid key agreement need to enforce that policy on
retries as well as on initial connections.

In accordance with Section 4.3.8 of {{RFC9846}}, clients and servers MUST NOT
reuse a curveSM2MLKEM768 key share across connections. This restriction
applies to each component of the key share.

Implementations should use side-channel-resistant primitives and
cryptographically secure randomness. The holder of the decapsulation key can
recover the encapsulation randomness. A weak generator shared between
components could therefore compromise both. Implementations MUST NOT reuse
randomness across distinct encapsulation operations.

In DTLS 1.3, the client share alone occupies 1249 octets. Depending on the
path MTU, the ClientHello may require handshake fragmentation. Implementations
should account for reassembly memory and retransmission costs and follow the
fragmentation, retransmission, and address validation procedures in
{{RFC9147}}. Refragmenting a handshake message preserves its original key
share and does not invoke encapsulation again.

--- back

# Change Log

RFC Editor: Please remove this appendix before publication.

## Changes from -04

* Add Gefei Li as an author.
* Add a Motivation subsection.
* Clarify that the curveSM2 share must begin with the octet 0x04.

## Changes from -03

* Specify DTLS 1.3 applicability and request an update to the existing registration for group 4590.
* Clarify share encoding, validation, alerts, and shared secret derivation. The wire format and component order are unchanged.
* Update references and expand security considerations.
