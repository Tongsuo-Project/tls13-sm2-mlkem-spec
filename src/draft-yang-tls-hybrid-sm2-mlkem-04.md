---
title: Hybrid Post-quantum Key Exchange SM2-MLKEM for TLSv1.3
abbrev: TLSv1.3 hybrid SM2-MLKEM Key Exchange
docname: draft-yang-tls-hybrid-sm2-mlkem-04
date: 2026-07-21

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
        facsimile: +86-10-5886-6630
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

normative:
  RFC2119:
  RFC8174:
  RFC8446:
  RFC8998:
  ISO-SM2:
    title: >
      IT Security techniques -- Digital signatures with appendix -- Part 3:
      Discrete logarithm based mechanisms
    target: https://www.iso.org/standard/76382.html
    author:
      org: International Organization for Standardization
    date: 2018-11
    seriesinfo:
      ISO: ISO/IEC 14888-3:2018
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
  GBT.32918.2-2016:
    title: >
      Information security technology — Public key cryptographic algorithm SM2
      based on elliptic curves — Part 2: Digital signature algorithm
    target: http://www.gmbz.org.cn/upload/2018-07-24/1532401673138056311.pdf
    author:
      org: Standardization Administration of China
    date: 2017-03-01
    seriesinfo:
      GB/T: 32918.2-2016
  GBT.32918.5-2016:
    title: >
      Information security technology — Public key cryptographic algorithm SM2
      based on elliptic curves — Part 5: Parameter definition
    target: http://www.gmbz.org.cn/upload/2018-07-24/1532401863206085511.pdf
    author:
      org: Standardization Administration of China
    date: 2017-03-01
    seriesinfo:
      GB/T: 32918.5-2016
  hybrid:
    title: Hybrid key exchange in TLS 1.3
    target: https://datatracker.ietf.org/doc/html/draft-ietf-tls-hybrid-design-16
    author:
      org: Stebila, D., Fluhrer, S., and S. Gueron
    date: 2025-09-07
    seriesinfo:
      Work in Progress, Internet-Draft
  ecdhe-mlkem:
    title: Post-quantum hybrid ECDHE-MLKEM Key Agreement for TLSv1.3
    target: https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem-05
    author:
      org: Kris Kwiatkowski, Panos Kampanakis, Bas Westerbaan, Douglas Stebila 
    date: 2026-05-26
    seriesinfo:
      Work in Progress, Internet-Draft

# --- note_IESG_Note
#
# bla bla bla

--- abstract

This document specifies how to form a hybrid key exchange with CurveSM2
and MLKEM in Transport Layer Security (TLS) protocol version 1.3.

Related IETF drafts include {{hybrid}} and {{ecdhe-mlkem}}.


--- middle

Introduction        {#intro}
============

This document introduces one new NamedGroup and related key exchange scheme in TLSv1.3 protocol.
This NamedGroup is used in the Supported Groups extension during the handshake procedure of
TLSv1.3, to achieve a hybrid key exchange in combination with the post-quantum key exchange algorithm
ML-KEM768 ({{FIPS203}}):

~~~~~~~~
   NamedGroup curveSM2MLKEM768 = { 4590 (0x11EE) };
~~~~~~~~

This new NamedGroup uses an elliptic curve called curveSM2 which is defined in SM2 related
standards. Those standards are either published by international standard organizations
or by Chinese standard organizations. Please read {{sm2-curve}}.

The SM2 Elliptic Curve    {#sm2-curve}
-------------------

SM2, ISO/IEC 14888-3:2018 {{ISO-SM2}} (as well as in {{GBT.32918.2-2016}})
is a set of elliptic curve based cryptographic algorithms including digital signature,
public key encryption and key exchange scheme. In this document, only the
SM2 elliptic curve is involved, which has already been assigned by IANA.

Please read {{curvesm2}} for more information.

Motivation      {#motivation}
-----------

{{RFC8998}} defined the ShangMi (SM) cipher suites for TLS 1.3, enabling
deployments that are required to use the SM algorithm suite to interoperate
over TLSv1.3. Such a requirement typically arises where applicable national
cryptographic regulations mandate the use of the SM algorithms.

The transition to post-quantum cryptography introduces a parallel requirement
for those same deployments. They need protection against the
"harvest-now, decrypt-later" threat posed by a future cryptographically
relevant quantum computer, yet they cannot simply switch to a non-SM key
exchange. Following the hybrid approach described in {{hybrid}}, this document
combines the classical curveSM2 ECDHE key exchange with the post-quantum key
encapsulation mechanism ML-KEM768 {{FIPS203}} in a single TLSv1.3 NamedGroup.
The derived secret remains secure as long as either component is unbroken, so
an SM-constrained deployment can adopt post-quantum protection without
abandoning the classical algorithm it is required to use.

In this sense this document is the post-quantum counterpart of {{RFC8998}}:
where {{RFC8998}} brought the SM cipher suites to TLSv1.3, this document
carries that work into the post-quantum transition.

Terminology     {#term}
-----------

Although this document is not an IETF Standards Track publication it
adopts the conventions for normative language to provide clarity of
instructions to the implementer, and to indicate requirement levels
for compliant TLSv1.3 implementations.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
{{RFC2119}} {{RFC8174}} when, and only when, they appear in all capitals,
as shown here.


Hybrid Key Exchange Scheme Definitions  {#definitions}
=========================

TLS Versions
------------

The new supported group item and related key exchange scheme defined in this document
are only applicable to TLSv1.3.

Implementations of this document MUST NOT apply this supported group or
key exchange scheme to any older versions of TLS.

CurveSM2
--------------

The hybrid key exchange scheme defined in this document uses a fixed elliptic curve
parameter set defined in {{GBT.32918.5-2016}}. This curve has the name curveSM2.

As per {{RFC8998}}, the SM2 elliptic curve ID used in the Supported Groups extension is defined as:

~~~~~~~~
      NamedGroup curveSM2 = { 41 };
~~~~~~~~

Implementations of the hybrid key exchange mechanism defined in this document MUST conform to
what {{GBT.32918.5-2016}} requires, that is to say, the only valid elliptic curve
parameter set for SM2 signature algorithm (a.k.a curveSM2) is defined as follows:

~~~~~~~~
   curveSM2: a prime field of 256 bits

   y^2 = x^3 + ax + b

   p  = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF
        FFFFFFFF 00000000 FFFFFFFF FFFFFFFF
   a  = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF
        FFFFFFFF 00000000 FFFFFFFF FFFFFFFC
   b  = 28E9FA9E 9D9F5E34 4D5A9E4B CF6509A7
        F39789F5 15AB8F92 DDBCBD41 4D940E93
   n  = FFFFFFFE FFFFFFFF FFFFFFFF FFFFFFFF
        7203DF6B 21C6052B 53BBF409 39D54123
   Gx = 32C4AE2C 1F198119 5F990446 6A39C994
        8FE30BBF F2660BE1 715A4589 334C74C7
   Gy = BC3736A2 F4F6779C 59BDCEE3 6B692153
        D0A9877C C62A4740 02DF32E5 2139F0A0
~~~~~~~~

The above elliptic curve parameter set is also previously defined in {{RFC8998}}.

Hybrid Key Exchange  {#kx}
------------

### Hello Messages

The use of the hybrid named group defined by this document is negotiated during
the TLS handshake with information exchanged in the Hello messages.

The main procedure follows what {{hybrid}} defines. That is to say, the
non-post-quantum part (a.k.a. the ECDHE part) of the hybrid key exchange is based
on standard ECDH with curveSM2.

#### ClientHello

To use the hybrid named group curveSM2MLKEM768 defined by this document, a TLSv1.3
client MUST include 'curveSM2MLKEM768' in the 'supported_groups' extension of the
ClientHello structure defined in Section 4.2.7 of {{RFC8446}}.

Then the TLS client's 'key_exchange' value of the 'key_share' extension is the
concatenation of the curveSM2 ephemeral share and ML-KEM768 encapsulation key.

The ECDHE share is the serialized value of the uncompressed ECDH point representation
as defined in Section 4.2.8.2 of {{RFC8446}}.  The size of the client share is 1249 bytes
(65 bytes for the curveSM2 public key and 1184 bytes for ML-KEM).

#### ServerHello

If a TLSv1.3 server receives a ClientHello message containing the hybrid named group
curveSM2MLKEM768 defined in this document, it MAY choose to negotiate on it.

If so, then the server MUST construct its 'key_exchange' value of the 'key_share'
extension as the concatenation of the server's ephemeral curveSM2 share encoded in
the same way as the client share and an ML-KEM ciphertext encapsulated by the client's
encapsulation key. The size of the server share is 1153 bytes (65 bytes for the
curveSM2 share and 1088 bytes for the ML-KEM ciphertext).

### Key Scheduling

According to {{hybrid}}, the shared secret is calculated in a 'concatenation'
approach: the two shared secrets are concatenated together and used as the
shared secret in the standard TLSv1.3 key schedule.

Thus for curveSM2MLKEM768, the shared secret is the concatenation of the
ECDHE and ML-KEM shared secret.  The ECDHE shared secret is the x-coordinate
of the ECDH shared secret elliptic curve point represented as an octet string
as defined in Section 7.4.2 of {{RFC8446}}. 
The size of the shared secret is 64 bytes (32 bytes for each part).

Both client and server MUST calculate the ECDH part of the shared secret as
described in Section 7.4.2 of {{RFC8446}}.

As already described in {{RFC8998}}, SM2 is actually a set of cryptographic
algorithms including one key exchange protocol which defines methods such as
key derivation function, etc. This document does not use an SM2 key exchange
protocol, and an SM2 key exchange protocol SHALL NOT be used in the hybrid key exchange
scheme defined in {{kx}}. Implementations of this document MUST always conform to
what TLSv1.3 {{RFC8446}} and its successors require about the key derivation and
related methods.

IANA Considerations
===================

IANA has assigned the value 4590 (0x11EE) with the name 'curveSM2MLKEM768', to the
"TLS Supported Groups" registry:

| Value |     Description     | DTLS-OK | Recommended | Reference |
|------:+---------------------+---------+-------------+-----------|
| 4590 (0x11EE)  |  curveSM2MLKEM768   |   No    |     No      | this document  |


Security Considerations
=======================

The security of the curveSM2MLKEM768 hybrid key exchange follows the general
analysis of hybrid key exchange in TLS 1.3 {{hybrid}}.

Hybrid robustness: the shared secret is the concatenation of the curveSM2
ECDHE shared secret and the ML-KEM768 shared secret ({{kx}}), which is then
consumed by the standard TLSv1.3 key schedule {{RFC8446}}. The combined key
exchange remains secure as long as at least one of the two components is
secure: an adversary able to break curveSM2 (for example, with a
cryptographically relevant quantum computer) but not ML-KEM768, or able to
break ML-KEM768 but not curveSM2, still cannot recover the derived secret.
No security is claimed in the case where both components are broken.

Key share validation: as with {{ecdhe-mlkem}}, both client and server MUST
process the ECDH part as described in Section 4.2.8.2 of {{RFC8446}},
including all validity checks, and abort with an illegal_parameter alert if a
check fails. ML-KEM768 encapsulation and decapsulation MUST be performed as
specified in {{FIPS203}}, including the input validation required there.

Ephemeral use: the curveSM2 key pair and the ML-KEM768 key pair SHOULD be
freshly generated for each handshake. Reusing either component across
handshakes forgoes forward secrecy for the connections involved.

Transcript binding: both the client's and the server's 'key_exchange' values
are included in the TLSv1.3 handshake transcript, which binds the negotiated
group and the exchanged shares to the derived keys and, together with the
negotiation protections of {{RFC8446}}, prevents downgrade or mix-and-match
attacks between this group and other offered groups.

Security level: curveSM2MLKEM768 targets a post-quantum security level
consistent with ML-KEM768 {{FIPS203}}; the curveSM2 component provides
classical security consistent with a 256-bit prime field elliptic curve.

--- back
