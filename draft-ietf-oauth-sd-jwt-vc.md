%%%
title = "SD-JWT-based Verifiable Digital Credentials (SD-JWT VC)"
abbrev = "SD-JWT VC"
ipr = "trust200902"
area = "Security"
workgroup = "Web Authorization Protocol"
keyword = ["security", "oauth2", "sd-jwt"]
updates = [7800]

[seriesInfo]
name = "Internet-Draft"
value = "draft-ietf-oauth-sd-jwt-vc-latest"
stream = "IETF"
status = "standard"

[[author]]
initials="O."
surname="Terbu"
fullname="Oliver Terbu"
organization="MATTR"
    [author.address]
    email = "oliver.terbu@mattr.global"

[[author]]
initials="D."
surname="Fett"
fullname="Daniel Fett"
organization="Authlete Inc."
    [author.address]
    email = "mail@danielfett.de"

[[author]]
initials="B."
surname="Campbell"
fullname="Brian Campbell"
organization="Ping Identity"
    [author.address]
    email = "bcampbell@pingidentity.com"

%%%

.# Abstract

This specification describes data formats as well as validation and processing
rules to express Verifiable Digital Credentials with JSON payloads with and without selective disclosure based on the SD-JWT format.

Furthermore, this specification updates RFC7800 to allow for the Confirmation Claim (`cnf`) to be used regardless of the presence or absence of other claims.

{mainmatter}

# Introduction

## Issuer-Holder-Verifier Model

In the Issuer-Holder-Verifier Model, Issuers issue Verifiable Digital Credentials to a
Holder, who can then present the credentials to Verifiers. Verifiable Digital
Credentials are cryptographically secured statements about a Subject, typically the Holder.

(#abstract-model) depicts the Issuer-Holder-Verifier model.

~~~ ascii-art
         +------------+
         |            |
         |   Issuer   |
         |            |
         +------------+
               |
        Issues SD-JWT VC
               |
               v
         +------------+
         |            |
         |   Holder   |
         |            |
         +------------+
               |
       Presents SD-JWT VC
               |
               v
         +-------------+
         |             |-+
         |  Verifiers  | |-+
         |             | | |
         +-------------+ | |
           +-------------+ |
             +-------------+
~~~
Figure: Abstract Depiction of the Issuer-Holder-Verifier Model {#abstract-model}

Verifiers can check the authenticity of the data in Verifiable Digital Credentials.
Verifiers can also optionally enforce Key Binding, which requires the Holder to prove
they are the intended Holder of the Verifiable Digital Credential.
This proof is typically done by demonstrating possession of a cryptographic
key referenced in the credential. This process is further
described in [@!RFC9901].

## SD-JWT as a Credential Format

JSON Web Tokens (JWTs) [@!RFC7519] can in principle be used to express
Verifiable Digital Credentials in a way that is easy to understand and process as it
builds upon established web primitives.

Selective Disclosure for JSON Web Tokens (SD-JWT) [@!RFC9901] is
a specification that introduces conventions to support selective disclosure for
JWTs: For an SD-JWT document, a Holder can decide which claims to release (within
bounds defined by the Issuer).

SD-JWT builds on JWT/JWS. It can also be used when there are no selectively
disclosable claims.
However, SD-JWT itself does not define
the claims that must be used within the payload or their semantics.

This specification uses SD-JWT and the well-established JWT content rules and
extensibility model as basis for representing Verifiable Digital Credentials with JSON
payloads. These Verifiable Digital Credentials are called SD-JWT VCs. The use of
selective disclosure in SD-JWT VCs is optional.

An SD-JWT VC is verifiable through the Issuer's signature and, when Key Binding is
used, through the Holder's proof of possession of the key referenced in the `cnf`
claim. What the credential means, that is, the semantics of its claims, is identified
by its type, which is conveyed in the `vct` claim ((#type-claim)). Type Metadata
((#type-metadata)) can be retrieved for a type and describes it to Consumers, including
how the credential and its claims are displayed. The `aka_vcts` claim
((#aka-vcts-claim)) lists further types that the credential also has.

SD-JWT VCs can contain claims that are registered in the "JSON Web Token Claims"
registry [@IANA.JWT], as well as public and
private claims as defined in [@!RFC7519].

## Requirements Notation and Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 [@!RFC2119] [@!RFC8174]
when, and only when, they appear in all capitals, as shown here.

## Terms and Definitions

This specification uses the terms "Holder", "Issuer", "Verifier", "Disclosure", "Selectively Disclosable JWT (SD-JWT)", "Key Binding",
"Key Binding JWT (KB-JWT)", "Selectively Disclosable JWT with Key Binding (SD-JWT+KB)" defined by
[@!RFC9901].

Consumer:
: An application retrieving and processing documents and resources defined in this specification, in particular the Type Metadata specified in (#type-metadata). This typically includes Issuers, Verifiers, and Holders.

Publisher:
: An entity that publishes Type Metadata or other auxiliary documents referenced by an SD-JWT VC (for example via a `vct` URI), but that is not necessarily the Issuer of the SD-JWT VC. A Publisher can be a standardization body, community, ecosystem authority, or any other party defining credential types or associated metadata.

Verifiable Digital Credential:
:  An assertion with claims about a Subject that is cryptographically secured by an Issuer (usually by a digital signature).

SD-JWT-based Verifiable Digital Credential (SD-JWT VC):
: A Verifiable Digital Credential encoded using the format defined in
[@!RFC9901]. It may or may not contain
selectively disclosable claims.
Note that the three-word term “Verifiable Digital Credential” is used to distinguish it from the W3C Verifiable Credentials Data Model
and to better align with preferred terminology emerging elsewhere (see, for example, [@?NIST-BLOG.VDCE]).
However, the “D” is omitted in the short form “SD-JWT VC” in order to preserve the name that has been widely
used to refer to this specification since its inception.

Unsecured Payload of an SD-JWT VC:
: A JSON object containing all selectively disclosable and non-selectively disclosable claims
of the SD-JWT VC. The Unsecured Payload acts as the input JSON object to issue
an SD-JWT VC complying to this specification.

# Verifiable Digital Credentials based on SD-JWT

This section defines encoding, validation and processing rules for SD-JWT VCs.

## Media Type

Where a media type is used to identify an SD-JWT VC compliant with this specification,
it MUST be `application/dc+sd-jwt`, where the base subtype name `dc` stands for "digital credential".

## Data Format

SD-JWT VC uses the SD-JWT format defined in [@!RFC9901, section 4].
Use of the JWS JSON Serialization per [@!RFC9901, section 8] for SD-JWT VC is not precluded
but the specific details are beyond the scope of this specification.

Note that in some cases, an SD-JWT VC can have no selectively disclosable
claims, and therefore the encoded SD-JWT will not contain any Disclosures.

### JOSE Header

This section defines JWT header parameters for the SD-JWT component of the
SD-JWT VC.

The Issuer MUST include the `typ` header parameter in the SD-JWT. The `typ` value MUST
use `dc+sd-jwt`. This indicates that the payload of the SD-JWT contains plain
JSON and follows the rules defined in this specification. It further
indicates that the SD-JWT is an SD-JWT component of an SD-JWT VC.

(#decoded-header) is an example of a decoded SD-JWT header:

```json
{
  "alg": "ES256",
  "typ": "dc+sd-jwt"
}
```
Figure: Decoded SD-JWT VC Header {#decoded-header}

### JWT Claims Set

This section defines the claims that can be included in the payload of
SD-JWT VCs.

#### Verifiable Digital Credential Type - `vct` Claim {#type-claim}

This specification defines the new JWT claim `vct` (for verifiable credential type). Its value MUST be a
case-sensitive string serving as an identifier
for the type of the SD-JWT VC. The `vct` value MUST be a Collision-Resistant
Name as defined in Section 2 of [@!RFC7515].

A type is associated with rules defining which claims are permitted or required
to appear in the Unsecured Payload of the SD-JWT VC and whether selective disclosure
is permitted, necessary, or prohibited for those claims.

This specification does not define any `vct` values; instead
it is expected that ecosystems using SD-JWT VCs define such values including
the semantics of the respective claims and associated rules (e.g., policies for issuing and
validating credentials beyond what is defined in this specification).

For example, a value of `https://credentials.example.com/identity_credential` can be associated with rules
that define that at least the registered JWT claims `given_name`, `family_name`, `birthdate`, and `address`
must appear in the Unsecured Payload. Additionally, the registered JWT claims `email` and `phone_number`,
and the private claims `is_over_18`, `is_over_21`, and `is_over_65` may be used.
The type might also indicate that any of the aforementioned claims can be selectively disclosable.
The content in (#example-with-vct) shows that `vct` value used to express the example type.

```json
{
  "vct": "https://credentials.example.com/identity_credential",
  "given_name": "Russ",
  "family_name": "Lasky",
  "birthdate": "1983-07-29",
  "address": {
    "street_address": "285 W Huntington Dr.",
    "locality": "Arcadia",
    "region": "CA",
    "postal_code": "91007"
  },
  "email": "sorryfolks@parksclosed.example",
  "exp": 1777707000,
  "cnf": {
    "jwk": {
      "kty": "EC", "crv": "P-256",
      "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
      "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
    }
  }
}
```
Figure: Example Unsecured Payload with `vct` {#example-with-vct}

The `vct` value also effectively identifies the version of the credential type definition,
as it ties a particular instance of a credential to a specific structure, set of semantics, and rules.
When evolving a credential type without updating the version, changes to the structure or meaning of the associated claims
need to be made in a way that preserves compatibility with existing implementations.

If a change alters the meaning of existing content, adds new required claims, removes
previously required elements, or otherwise introduces incompatibilities, it is
generally advisable to treat that as a new version of the credential type and to
convey it using a new `vct` value. This allows different versions of a credential
type to coexist and helps ensure that participants interpret credentials consistently.
For example, if such a need came about for the hypothetical type `urn:example:eudi:pid:aendgard:1`,
a new version could be defined using a 'vct' of `urn:example:eudi:pid:aendgard:2`.

#### Other Credential Types - `aka_vcts` Claim {#aka-vcts-claim}

This specification defines the new JWT claim `aka_vcts`. Its value MUST be a
non-empty array of case-sensitive strings, each identifying an additional type
of the SD-JWT VC. Each value
MUST be a Collision-Resistant Name as defined in Section 2 of [@!RFC7515], as
required for `vct` values in (#type-claim). The array MUST NOT contain the value
of the `vct` claim of the SD-JWT VC. The order of the values in the array is
not significant and does not convey any information about the relationships
between the types.

An SD-JWT VC containing the `aka_vcts` claim is a Verifiable Digital
Credential of the type identified by the `vct` claim and, additionally, of each
of the types identified by the values in the `aka_vcts` claim. This is
typically used when the type identified by the `vct` claim is derived from a
more general type, which is then included in the `aka_vcts` claim.

The `aka_vcts` claim is particularly useful in issuance and presentation protocols,
where the receiving party (a Holder during issuance or a Verifier during presentation)
matches the type of a received SD-JWT VC against the type it requested or
expects.
For the purpose of type matching, a Holder or Verifier treats an SD-JWT VC as being
of a given type, if that type is the `vct` value or one of the values of the `aka_vcts` array.
Type Metadata, which is optional and may not be available, describes a type but
does not determine the types of an SD-JWT VC (see (#extending-type-metadata)),
so issuance and presentation protocols rely on the `vct` and `aka_vcts` claims
for type matching.
For example, a Verifier requesting a credential of the hypothetical
type `urn:example:eudi:pid` that receives an SD-JWT VC with a `vct` value of
`urn:example:eudi:pid:aendgard:1` can determine from an `aka_vcts` value of
`["urn:example:eudi:pid"]` that the received credential is also of the
requested type.

When the type in `vct` is derived from, extends, or is otherwise meant to be accepted
as one or more general types, the Issuer SHOULD list those types in `aka_vcts`.
An Issuer can omit such a type if the SD-JWT VC is not meant to be accepted as that
type, for example when the type in `vct` extends another type only to inherit its
Type Metadata. Holders and Verifiers requesting or expecting an omitted type do not
treat the SD-JWT VC as being of that type.

The content in (#example-with-aka-vcts) shows an excerpt of an Unsecured
Payload using the `aka_vcts` claim to express this example.

```json
{
  "vct": "urn:example:eudi:pid:aendgard:1",
  "aka_vcts": [
    "urn:example:eudi:pid"
  ]
}
```
Figure: Example Unsecured Payload excerpt with `aka_vcts` {#example-with-aka-vcts}

Note that the `aka_vcts` claim is asserted by
the Issuer and, like the `vct` claim, is only as trustworthy as the Issuer
itself.

The `aka_vcts` claim is independent of Type Metadata ((#type-metadata))
and, in particular, orthogonal to the `extends` property: the claim can be used
whether or not Type Metadata exists for any of the listed types, and the listed
types are not required to be related to the type of the SD-JWT VC through the
`extends` property. The interaction between the `aka_vcts` claim and
Type Metadata using the `extends` property is described in
(#extending-type-metadata).

Because the values of the `aka_vcts` claim are not used to retrieve Type Metadata,
there is no `aka_vcts#integrity` counterpart to the `vct#integrity` claim; the integrity of
Type Metadata reached via the `extends` property is covered by `extends#integrity` as
described in (#document-integrity).

#### Registered JWT Claims {#claims}

SD-JWT VCs MAY use any claim registered in the "JSON Web Token Claims"
registry as defined in [@!RFC7519].

The following registered JWT claims, including any of their subclaims, when used in the SD-JWT component of an SD-JWT VC, MUST NOT be included in Disclosures and therefore MUST NOT be selectively disclosed:

* `iss`: OPTIONAL. As defined in [@!RFC7519, section 4.1.1] this claim explicitly indicates the Issuer of the Verifiable Digital Credential
    when it is not conveyed by other means (e.g., the subject of the end-entity certificate of an `x5c` header).
* `nbf`: OPTIONAL. The time before which the Verifiable Digital Credential MUST NOT be
accepted. See [@!RFC7519] for more information.
* `exp`: OPTIONAL. The expiry time of the Verifiable Digital Credential after which the
Verifiable Digital Credential is no longer valid. See [@!RFC7519] for more
information.
* `cnf`: OPTIONAL unless cryptographic Key Binding is to be supported, in which case it is REQUIRED. Contains the confirmation method identifying the proof of possession key as defined in [@!RFC7800]. It is RECOMMENDED that this contains a JWK as defined in Section 3.2 of [@!RFC7800]. For proof of cryptographic Key Binding, the KB-JWT in the presentation of the SD-JWT MUST be secured by the key identified in this claim.
* `vct`: REQUIRED. The type of the Verifiable Digital Credential, e.g.,
`https://credentials.example.com/identity_credential`, as defined in (#type-claim).
* `vct#integrity`: OPTIONAL. The hash of the Type Metadata document to provide integrity as defined in (#document-integrity).
* `aka_vcts`: OPTIONAL. An array of additional types of the Verifiable Digital
Credential, as defined in (#aka-vcts-claim).
* `status`: OPTIONAL. The information on how to read the status of the Verifiable Digital
Credential. See [@!I-D.ietf-oauth-status-list]
 for more information. When the `status` claim is present and using the `status_list` mechanism, the associated Status List Token MUST be in JWT format.

The following registered JWT claims are used within the SD-JWT component of the SD-JWT VC and MAY be included in Disclosures, i.e., can be selectively disclosed:

* `sub`: OPTIONAL. The identifier of the Subject of the Verifiable Digital Credential.
The Issuer MAY use it to provide the Subject
identifier known by the Issuer. There is no requirement for a binding to
exist between `sub` and `cnf` claims.
* `iat`: OPTIONAL. The time of issuance of the Verifiable Digital Credential. See
      [@!RFC7519] for more information.

##### Confirmation Claim Independence

The second paragraph of [@!RFC7800, section 3] requires that a JWT containing a `cnf` claim also contain either the `sub` or `iss` claim.
This specification explicitly overrides that requirement and updates [@!RFC7800] to nullify that requirement, as there are valid and
legitimate uses of key-bound SD-JWT VCs, SD-JWTs, and JWTs without either of those claims.
The issuer of a JWT might be conveyed by other means, such as the subject of the end-entity certificate in an `x5c` header parameter, or might be implied by the context of the protocol in which the JWT is used, for example, a JWT-based OAuth access token issued for use at a resource server that only accepts access tokens issued by a single authorization server.
A JWT's principal can be conveyed by claims other than `sub`, for instance, the examples in (#type-claim) and (#vc-sd-jwt-example) show usage of claims such as `given_name`, `family_name`, `birthdate`, `email`, and `phone_number`.

#### Public and Private JWT claims

Additionally, any public and private claims as defined in Sections 4.2 and 4.3 of
[@!RFC7519] MAY be used.

Binary data in claims SHOULD be encoded as data URIs as defined in [@!RFC2397]. Exceptions can be made when data formats are used that already define a text encoding suitable for use in JSON or where an established text encoding is commonly used. For example, images would make use of data URIs, whereas hash digests in base64 encoding do not need to be encoded as such.

An example of a claim containing binary data encoded as a data URI is shown in (#ExamplePID).

#### SD-JWT VC without Selectively Disclosable Claims

An SD-JWT VC can have no selectively disclosable claims.
In that case, the SD-JWT VC MUST NOT contain the `_sd` claim in the JWT body. It also
MUST NOT have any Disclosures.

## Example {#vc-sd-jwt-example}

### Issuance

(#user-claims1) is an example of the user data of an Unsecured Payload of an
SD-JWT VC.

<{{examples/01/user_claims.json}}
Figure: Unsecured Payload Example {#user-claims1}

(#sd-jwt-payload1) shows how the Unsecured Payload
above can be used in an SD-JWT where the resulting SD-JWT VC contains
only claims about the Subject that are selectively disclosable:

<{{examples/01/sd_jwt_payload.json}}
Figure: SD-JWT Payload Example {#sd-jwt-payload1}

Note that a `cnf` claim has been added to the SD-JWT payload to express the
confirmation method of the Key Binding.

The following are the Disclosures belonging to the SD-JWT payload above:

{{examples/01/disclosures.md}}

The SD-JWT and the Disclosures would then be serialized by the Issuer into the format shown in (#issuance1) for issuance to the Holder.

<{{examples/01/sd_jwt_issuance.txt}}
Figure: SD-JWT VC Example {#issuance1}

### Presentation

(#presentation1) is an example of a presentation of the SD-JWT shown in (#vc-sd-jwt-example) including a KB-JWT.
In this presentation, the Holder provides only the Disclosures for the `address` and `is_over_65` claims.
Other claims are not disclosed to the Verifier.

<{{examples/01/sd_jwt_presentation.txt}}
Figure: Presented SD-JWT+KB Example {#presentation1}

After validation, the Verifier will have the processed SD-JWT payload in (#verified-payload1) available for further handling.

<{{examples/01/verified_contents.json}}
Figure: Verified SD-JWT Payload Example {#verified-payload1}

The example in (#presentation2) shows a presentation of a (similar but different) SD-JWT without a
KB-JWT.

<{{examples/02/sd_jwt_presentation.txt}}
Figure: Presented SD-JWT Example {#presentation2}

The Verifier will have the following processed SD-JWT payload shown in (#verified-payload2) after validation.

<{{examples/02/verified_contents.json}}
Figure: Processed SD-JWT Payload Example {#verified-payload2}

## Verification and Processing {#vc-sd-jwt-verification-and-processing}

The recipient (Holder or Verifier) of an SD-JWT VC MUST process and verify an
SD-JWT VC as described in Section 7 of [@!RFC9901].
The check in point 2.c of Section 7.1 of [@!RFC9901],
which validates the Issuer and ensures that the signing key belongs to the Issuer,
MUST be satisfied by determining and validating the public verification key used to verify the Issuer-signed JWT,
employing a key discovery and validation mechanism (defined in (#key-stuff)) that is permitted for the Issuer according to policy.

If Key Binding is required (refer to the security considerations in Section 9.5 of [@!RFC9901]), the Verifier MUST verify the KB-JWT
according to Section 7.3 of [@!RFC9901]. To verify
the KB-JWT, the `cnf` claim of the SD-JWT MUST be used.

After the processed SD-JWT payload is available to the recipient, a Holder or Verifier MAY process Type Metadata as described in (#processing-type-metadata).
If Type Metadata is processed, the rules defined in (#processing-type-metadata) apply and can require the SD-JWT VC to be rejected.

If there are no selectively disclosable claims, there is no need to process the
`_sd` claim nor any Disclosures.

If `status` is present in the verified payload of the SD-JWT, the status SHOULD
be checked. A Verifier that does not check the status cannot detect that the
Verifiable Digital Credential has been revoked or suspended and accepts that risk
according to its policy. Verifier policy decides whether to reject or accept a presentation of
a SD-JWT VC based on the status of the Verifiable Digital Credential.

Additional validation rules MAY apply, but their use is out of the scope of this
specification.

## Issuer Verification Key Discovery and Validation {#key-stuff}

A key discovery and validation mechanism defines how a Verifier determines the appropriate key and associated procedure for
verifying the signature of an Issuer-signed JWT.
This allows for flexibility in supporting different trust anchoring systems and key resolution methods
without changing the core processing model.

A recipient MUST determine and validate the public verification key for the Issuer-signed JWT using
a supported key discovery and validation mechanism that is permitted for the given Issuer according to policy.
This specification defines the following two mechanisms:

- JWT VC Issuer Metadata: A mechanism to retrieve the Issuer's public key using web-based resolution. When the value of the `iss` claim of the Issuer-signed JWT is an HTTPS URI, the recipient obtains the public key using the keys from JWT VC Issuer Metadata as defined in (#jwt-vc-issuer-metadata).

- Inline X.509 Certificates: A mechanism to retrieve the Issuer's public key using the X.509 certificate chain in the SD-JWT header. When the protected header of the Issuer-signed JWT contains the `x5c` parameter ([@!RFC7515, section 4.1.6]), the recipient uses the public key from the end-entity certificate of the certificates from that `x5c` header parameter and validates the X.509 certificate chain according to [@!RFC7515, section 4.1.6] and [@!RFC5280] against a trust anchor permitted for the Issuer according to policy (a certificate in the `x5c` header parameter is not a trust anchor merely because it is included there). In this case, the Issuer of the Verifiable Digital Credential is the subject of the end-entity certificate. An `iss` claim, if present, is not authenticated by this mechanism (see below); a recipient MAY reject an SD-JWT VC whose `iss` value is not bound to the end-entity certificate according to its policy, and Issuers using this mechanism should not include an `iss` claim without such a binding.

An SD-JWT VC can carry the inputs for more than one mechanism, for example both an HTTPS `iss` value and an `x5c` header parameter. The recipient's policy determines which mechanism applies to an Issuer; the SD-JWT VC does not. The Issuer is identified as defined by the mechanism in use. A recipient MUST NOT treat inputs of other mechanisms as identifying the Issuer unless its policy binds them to that identity, for example an `iss` value to the end-entity certificate through a Subject Alternative Name ([@!RFC5280, section 4.2.1.6]) or a configured mapping, and the recipient has verified that binding.

To enable different trust anchoring systems or key resolution methods, separate specifications or ecosystem regulations
may define additional key discovery and validation mechanisms that complement or override those defined above; however, the specifics of such mechanisms are out of scope for this specification.
See (#ecosystem-verification-rules) for related security considerations.

If a recipient cannot validate that the public verification key corresponds to the Issuer of the Issuer-signed JWT using a permitted key discovery and validation mechanism, the SD-JWT VC MUST be rejected.

# Retrieving Documents and Resources via HTTP {#http-retrieval}

This specification defines several documents and resources that a Consumer
retrieves via HTTP URLs: the JWT VC Issuer Metadata configuration and the JWK
Set referenced by `jwks_uri` ((#jwt-vc-issuer-metadata)), Type Metadata documents
referenced by `vct` claims and `extends` properties
((#retrieving-type-metadata)), and rendering resources such as logos, background
images, and SVG templates ((#rendering-metadata)). The requirements in this
section apply to every such retrieval.

HTTP requests and responses used with this specification are governed by HTTP
semantics [@!RFC9110] and HTTP caching [@!RFC9111]. A document or resource is
retrieved by sending an HTTP `GET` request to its URL. A successful response
carries a representation of the requested document or resource as its content;
the expected media type of that representation is defined in the section
defining the respective document or resource. A Consumer MUST NOT use the
content of an error response (a response with a 4xx or 5xx status code) in
place of the requested document or resource.

All URLs dereferenced according to this specification MUST use the `https:`
scheme. As an exception, the rendering resource URIs defined in
(#rendering-metadata) MAY alternatively be `data:` URIs [@!RFC2397], which
embed the resource and do not involve any retrieval.

A server can respond to a request with an HTTP redirect (a 3xx status code, see
Section 15.4 of [@!RFC9110]). A Consumer that
follows redirects MUST limit the number of redirects followed for a single
retrieval, MUST NOT follow redirects to URLs not using the HTTPS scheme, and
MUST apply the URL validation described in (#ssrf) to every URL it connects
to, i.e., to the originally dereferenced URL as well as to every redirect
target.

Consumers MUST perform each retrieval in a time-bound and size-bound manner to
prevent resource exhaustion and denial-of-service attacks, and MUST validate
that the response content conforms to the format defined for the respective
document or resource before processing it.

Unless a document can be cached indefinitely based on integrity metadata as
described in (#retrieval-from-local-cache), the freshness and reuse of
retrieved documents and resources is governed by the HTTP caching model
[@!RFC9111]. Issuers and Publishers should include an explicit freshness
lifetime (e.g., a `Cache-Control: max-age` response directive) in their
responses.

# JWT VC Issuer Metadata {#jwt-vc-issuer-metadata}

This specification defines the JWT VC Issuer Metadata to retrieve the JWT VC
Issuer Metadata configuration of the Issuer of the SD-JWT VC. The Issuer
is identified by the `iss` claim in the JWT. Use of the JWT VC Issuer Metadata
is OPTIONAL.

Issuers publishing JWT VC Issuer Metadata MUST make a JWT VC Issuer Metadata
configuration available at the location formed by inserting the well-known string
`/.well-known/jwt-vc-issuer` between the host component and the path
component (if any) of the `iss` claim value in the JWT. The `iss` MUST
be a case-sensitive URL using the HTTPS scheme that contains scheme, host and,
optionally, port number and path components as defined in [@!RFC3986], but no
query or fragment components. The path component, if present, MUST NOT contain
any dot-segments (i.e., the discrete path segments "`.`" and "`..`" described
in [@!RFC3986, section 3.3]).
Lowercasing the scheme and host components of the `iss` value is RECOMMENDED, as mentioned in
[@RFC7519, section 7.3], to provide a consistent representation of the value despite
the case-insensitive treatment of those components per [@!RFC3986].

## JWT VC Issuer Metadata Request

A JWT VC Issuer Metadata configuration MUST be queried using an HTTP `GET` request
at the path defined in (#jwt-vc-issuer-metadata), following the rules defined in
(#http-retrieval).

(#GET) is an example of an HTTP request for the JWT VC Issuer
Metadata configuration when `iss` is set to `https://example.com`:

```http-message
GET /.well-known/jwt-vc-issuer HTTP/1.1
Host: example.com
```
Figure: Example HTTP Request for JWT VC Issuer Metadata {#GET}

If the `iss` value contains a path component, any terminating `/` MUST be
removed before inserting `/.well-known/` and the well-known URI suffix
between the host component and the path component.

(#GET1234) is an example of an HTTP request for the JWT VC Issuer
Metadata configuration when `iss` is set to `https://example.com/tenant/1234`:

```http-message
GET /.well-known/jwt-vc-issuer/tenant/1234 HTTP/1.1
Host: example.com
```
Figure: Example HTTP Request for JWT VC Issuer Metadata {#GET1234}

## JWT VC Issuer Metadata Response

A successful response carries a representation of the JWT VC Issuer Metadata
configuration as its content, using the `application/json` media type. The
general requirements for HTTP retrieval defined in (#http-retrieval) apply.

This specification defines the following JWT VC Issuer Metadata configuration
parameters:

* `issuer`: REQUIRED. The Issuer identifier, which MUST be identical to the `iss`
value in the JWT.
* `jwks_uri`: OPTIONAL. URL string referencing the Issuer's JSON Web Key (JWK) Set
[@!RFC7517] document which contains the Issuer's public keys. The value of
this field MUST point to a valid JWK Set document. The JWK Set document is
retrieved as described in (#http-retrieval); its format and further processing
are defined in [@!RFC7517].
* `jwks`: OPTIONAL. Issuer's JSON Web Key Set [@!RFC7517] document value, which
contains the Issuer's public keys. The value of this field MUST be a JSON
object containing a valid JWK Set.

JWT VC Issuer Metadata MUST include either `jwks_uri` or `jwks` in their JWT VC
Issuer Metadata, but not both.

It is RECOMMENDED that the Issuer-signed JWT contains a `kid` JWT header parameter that can
be used to look up the public key in the JWK Set included by value or referenced
in the JWT VC Issuer Metadata.

(#example-metadata-jwks) is an example of an HTTP response carrying a JWT VC
Issuer Metadata configuration including `jwks`:

```http-message
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: max-age=3600

{
   "issuer":"https://example.com",
   "jwks":{
      "keys":[
         {
            "kid":"doc-signer-05-25-2022",
            "kty": "EC", "crv": "P-256",
            "x": "b28d4MwZMjw8-00CG4xfnn9SLMVMM19SlqZpVb_uNtQ",
            "y": "Xv5zWwuoaTgdS6hV43yI6gBwTnjukmFQQnJ_kCxzqk8"
         },
         {
            "kid":"doc-signer-06-05-2025",
            "kty": "EC", "crv": "P-256",
            "x":"DfjUx4WHBds61vGbqUQhsy3FGX13fAS13QWh2EHIkX8",
            "y":"NfqJt9Kp0EA93xq9ysO80DRZ_hCGlISz-pYLgv4RFvg"
         }
      ]
   }
}
```
Figure: Example HTTP Response with Metadata including a JSON Web Key Set {#example-metadata-jwks}

(#example-metadata-jwks-uri) is an example of a JWT VC Issuer Metadata
configuration including `jwks_uri`:

```json
{
   "issuer":"https://example.com",
   "jwks_uri":"https://jwt-vc-issuer.example.com/my_public_keys.jwks"
}
```
Figure: Example Metadata with a JSON Web Key Set URI {#example-metadata-jwks-uri}

Additional JWT VC Issuer Metadata configuration parameters MAY also be used.

## JWT VC Issuer Metadata Validation

The `issuer` value returned MUST be identical to the `iss` value of the
Issuer-signed JWT. If these values are not identical, the data contained in the response
MUST NOT be used.

# SD-JWT VC Type Metadata {#type-metadata}

An SD-JWT VC type, i.e., the `vct` value, is associated with Type Metadata defining, for example, information about the type and how credentials are displayed.

This section defines Type Metadata that can be associated with a type of an SD-JWT VC, as well as a method for retrieving the Type Metadata and processing rules. This Type Metadata is intended to be used, among other things, for the following purposes:

 * Developers of Issuers and Verifiers can use the Type Metadata to understand the
   semantics of the type and the associated rules. While in some cases,
   Issuers are the parties that define types, this is
   not always the case. For example, a type can be defined by a
   standardization body or a community.
 * Verifiers can use the Type Metadata to determine whether a credential is valid
   according to the rules of the type. For example, a Verifier can check
   whether a credential contains all required claims and whether the claims
   are selectively disclosable.
 * Holders can use the metadata to display the credential in a way that is
   consistent with the intent of the provider of the Type Metadata.

Type Metadata can be retrieved as described in (#retrieving-type-metadata).
Ecosystems can define rules for a `vct` value that specify whether Type Metadata is to be processed and which Type Metadata retrieval methods Consumers are expected to support.

## Type Metadata Example {#type-metadata-example}

This section only shows
excerpts, the full examples can be found in (#ExampleTypeMetadata).

The following in (#example-with-vct-for-type-metadata) is an example
of an SD-JWT VC payload, containing a `vct` claim
with the value `https://betelgeuse.example.com/education_credential/v42`.

```json
{
  "vct": "https://betelgeuse.example.com/education_credential/v42",
  "vct#integrity":
    "sha256-tQj2SF22hzb5+LGdjZHu4NRSwIslvDcoY6KHHOWnYlk=",
  ...
}
```
Figure: Example SD-JWT VC Payload with `vct` Claim {#example-with-vct-for-type-metadata}

Type Metadata for the type `https://betelgeuse.example.com/education_credential/v42`
can be retrieved using various mechanisms as described in
(#retrieving-type-metadata). For this example, the `vct` value is a URL as defined in
(#retrieval-from-vct-claim) and the Type Metadata document in (#example-type-metadata-document) is
retrieved from it:

```json
{
  "vct":"https://betelgeuse.example.com/education_credential/v42",
  "name":"Betelgeuse Education Credential - Version 42",
  "description":"This is our education credential. Don't panic.",
  "extends":
    "https://galaxy.example.com/galactic-education-credential/v2",
  "extends#integrity":
    "sha256-ilOUJsTultOwLfz7QUcFALaRa3BP/jelX1ds04kB9yU="
}
```
Figure: Example Type Metadata Document {#example-type-metadata-document}

Note: The hash of the Type Metadata document shown in the second example must be equal
to the one in the `vct#integrity` claim in the SD-JWT VC payload,
`tQj2SF22hzb5+LGdjZHu4NRSwIslvDcoY6KHHOWnYlk=` (see (#document-integrity) for details).

## Type Metadata Format {#type-metadata-format}

The Type Metadata document MUST be a JSON object. The following properties are
defined:

* `vct`: REQUIRED. The verifiable digital credential type described by this type metadata document.
* `name`: OPTIONAL. A human-readable name for the type, intended for developers reading
  the JSON document.
* `description`: OPTIONAL. A human-readable description for the type, intended for
  developers reading the JSON document.
* `extends`: OPTIONAL. A URI of another type that this type extends, as described in
  (#extending-type-metadata).
* `display`: An array of objects containing display information for the type, as described
  in (#display-metadata). This property is OPTIONAL.
* `claims`: An array of objects containing claim information for the type, as described in
  (#claim-metadata). This property is OPTIONAL.

Additionally, `extends#integrity` MAY be present as defined in (#document-integrity).

A Type Metadata document MAY contain additional top level or subordinate properties.
Consumers MUST ignore properties that are not understood.

An example of a Type Metadata document is shown in (#ExampleTypeMetadata).

## Retrieving Type Metadata {#retrieving-type-metadata}

A Consumer retrieving Type Metadata MUST ensure that the `vct` value in the
retrieved document is identical to the reference used to retrieve it. For
the initial document, that reference is the SD-JWT VC's `vct` claim value. For a
parent document, that reference is the immediate child's `extends` property value.

If the claim `vct#integrity` is present in the SD-JWT VC, its value
MUST be an "integrity metadata" string as defined in (#document-integrity).

The following sections define methods to retrieve Type Metadata.

### From a URL in the `vct` Claim {#retrieval-from-vct-claim}

A URI in the `vct` claim can be used to express a type. If the
type is a URL using the HTTPS scheme, Type Metadata might be retrievable from that URL, and
it is at the consumer's discretion whether to attempt to retrieve Type Metadata from the URL.

The Type Metadata is retrieved from that URL using an HTTP `GET` request,
following the rules defined in (#http-retrieval). A successful response
carries a JSON object as defined in (#type-metadata-format) as its content,
using the `application/json` media type.

### From a Registry {#retrieval-from-registry}

A Consumer MAY use a registry to retrieve Type Metadata for a SD-JWT VC type,
e.g., if the type is not an HTTPS URL or if the Consumer does not have
access to the URL. A Consumer needs to trust the registry to provide correct Type Metadata for the type.

The registry MUST provide the Type Metadata in the same format as described in
(#type-metadata-format).

### Using a Defined Retrieval Method {#defined-retrieval-method}

Ecosystems can define additional methods for retrieving Type Metadata. For example, a
standardization body or a community can define a service which has to be used to
retrieve Type Metadata based on a URN in the `vct` claim.

### From a Local Cache {#retrieval-from-local-cache}

A Consumer MAY cache Type Metadata for an SD-JWT VC type. If a hash for integrity
protection is present for the Type Metadata as defined in (#document-integrity),
the Consumer MAY assume that the Type Metadata is static and cache it
indefinitely, keyed by the integrity metadata value. Because the integrity
metadata uniquely identifies the content of the document, such a cache MAY be
used regardless of any caching directives (such as `no-store`) in the HTTP
response. Otherwise, the Consumer MUST determine how long the Type Metadata can
be cached and reused according to the HTTP caching model defined in [@!RFC9111].
Publishers should therefore include an explicit freshness lifetime (e.g., a
`Cache-Control: max-age` response directive) in Type Metadata responses, as
described in (#http-retrieval).

## Extending Type Metadata {#extending-type-metadata}

An SD-JWT VC type can extend another type. The extended type is identified by the URI in
the `extends` property. Consumers MUST retrieve and process
Type Metadata for the extended type before processing the Type Metadata for the extending
type.

The extended type MAY itself extend another type. This can be used to create a
chain or hierarchy of types. The security considerations described in
(#circular-extends) apply in order to avoid problems with circular dependencies.

The `extends` property and the `aka_vcts` claim defined in
(#aka-vcts-claim) are orthogonal mechanisms: the types of an SD-JWT VC are
those asserted by the Issuer in the `vct` and `aka_vcts` claims, whereas
`extends` only determines which Type Metadata is inherited. Type Metadata does
not make an SD-JWT VC an instance of further types; when the type in the `vct`
claim extends other types, (#aka-vcts-claim) recommends that the Issuer list
those types in `aka_vcts`.

Processing details when extending type metadata are described in
(#display-metadata-extends) and (#claim-metadata-extends).

## Display Metadata {#display-metadata}

The `display` property is an array containing display information for the type.
The array contains an object for each locale that is supported by the
type. The consuming application uses the object containing the language tag it considers most
appropriate for the user.

The objects in the array have the following properties:

- `locale`: A language tag as defined in Section 2 of [@!RFC5646]. This property is REQUIRED.
- `name`: A human-readable name for the type, intended for end users. This
  property is REQUIRED.
- `description`: A human-readable description for the type, intended for end
  users. This property is OPTIONAL.
- `dir`: The base text direction of the human-readable string values in this object,
  such as `name` and `description`, and in nested objects, such as the `alt_text` of a
  logo in the rendering metadata, as one of the strings `ltr`, `rtl`, or `auto`. `ltr`
  and `rtl` set the paragraph direction for the Unicode Bidirectional Algorithm
  [@UAX9]; `auto` means that the direction is determined from the first strong
  character of each value. If absent, `auto` applies. This property is OPTIONAL.
- `rendering`: An object containing rendering information for the type, as
  described in (#rendering-metadata). This property is OPTIONAL.

The human-readable string values in a display object and its nested objects are
Unicode strings whose display direction follows from the Unicode Bidirectional
Algorithm [@UAX9]. Where the default resolution is not the intended one, Issuers
can set the `dir` property or include the Unicode directional formatting
characters in the value. The
language tag in `locale` can include a script subtag ([@!RFC5646, section 2.2.3]).

### Rendering Metadata {#rendering-metadata}

The `rendering` property is an object containing rendering information for the
type. The object MUST contain a property for each rendering method that is
supported by the type. The property name MUST be a rendering method identifier
and the property value MUST be an object containing the properties defined for
the rendering method.

The `uri` properties defined for the rendering methods below MUST be either
HTTPS URLs or `data:` URIs [@!RFC2397]. A resource referenced by an HTTPS URL,
including an SVG template, is retrieved as described in (#http-retrieval); the
requirements defined there, including those on redirects, time and size
bounds, and URL validation, apply to these retrievals. Logo and background
images are expected to be served with an appropriate image media type
(e.g., `image/png`), and SVG templates with the `image/svg+xml` media type.

#### Rendering Method "simple" {#rendering-method-simple}

The `simple` rendering method is intended for use in applications that do not
support SVG rendering. The object contains at least one of the following properties:

- `logo`: An object containing information about the logo to be displayed for
  the type, as described in (#logo-metadata). This property is OPTIONAL.
- `background_image`: An object containing information about the background image to be displayed for
  the type, as described in (#background-image-metadata). This property is OPTIONAL.
- `background_color`: An RGB color value as defined in [@!W3C.CSS-COLOR] for the background of the credential.
  This property is OPTIONAL.
- `text_color`: An RGB color value as defined in [@!W3C.CSS-COLOR] for the text of the credential. This property
  is OPTIONAL.

##### Logo Metadata {#logo-metadata}

The `logo` property is an object containing information about the logo to be
displayed for the type. The object contains the following properties:

- `uri`: A URI pointing to the logo image. This property is REQUIRED.
- `uri#integrity`: An "integrity metadata" string as described in
  (#document-integrity). This property is OPTIONAL.
- `alt_text`: A string containing alternative text for the logo image. This
  property is OPTIONAL.

##### Background Image Metadata {#background-image-metadata}

The `background_image` property is an object containing information about the background image to be
displayed for the type. The object contains the following properties:

- `uri`: A URI pointing to the background image. This property is REQUIRED.
- `uri#integrity`: An "integrity metadata" string as described in
  (#document-integrity). This property is OPTIONAL.


#### Rendering Method "svg_templates" {#rendering-method-svg}

The `svg_templates` rendering method is intended for use in applications that
support SVG rendering. svg_templates MUST contain an array of objects containing
information about the SVG templates available for the type. Each object contains
the following properties:

- `uri`: A URI pointing to the SVG template. This property is REQUIRED.
- `uri#integrity`: An "integrity metadata" string as described in
  (#document-integrity). This property is OPTIONAL.
- `properties`: An object containing properties for the SVG template, as
  described in (#svg-template-properties). This property is REQUIRED if more than
  one SVG template is present, otherwise it is OPTIONAL.

##### SVG Template Properties {#svg-template-properties}

The `properties` property is an object containing properties for the SVG
template. Consuming applications use these properties to find the best SVG
template available for display to the user based on the display properties
(landscape/portrait) and user preferences (color scheme, contrast). The object
contains at least one of the following properties:

- `orientation`: The orientation for which the SVG template is optimized, with
  valid values being `portrait` and `landscape`. This property is OPTIONAL.
- `color_scheme`: The color scheme for which the SVG template is optimized, with
  valid values being `light` and `dark`. This property is OPTIONAL.
- `contrast`: The contrast for which the SVG template is optimized, with valid
  values being `normal` and `high`. This property is OPTIONAL.

##### SVG Rendering {#svg-rendering}

A consuming application MUST preprocess the SVG template [@!W3C.SVG] by replacing placeholders
in the SVG template with properly escaped values of the claims in the credential. The
placeholders MUST be defined in the SVG template using the syntax
`{{svg_id}}`, where `svg_id` is an identifier defined in the claim metadata as
described in (#claim-metadata).

Placeholders MUST only be used in the text content of the SVG template and MUST NOT
be used in any other part of the SVG template, e.g., in attributes or comments.

A consuming application MUST ensure that all special characters in the claim
values are properly escaped before inserting them into the SVG template.
If invalid XML characters are present in the claim values, the consuming application
should reject and not render the SVG template. At least the following characters MUST be escaped:

- `&` as `&amp;`
- `<` as `&lt;`
- `>` as `&gt;`
- `"` as `&quot;`
- `'` as `&apos;`

If the `svg_id` is not present in the claim metadata, the consuming application
should reject and not render the SVG template. If the `svg_id` is present in the
claim metadata, but the claim is not present in the credential, the placeholder
MUST be replaced with an empty string or a string appropriate to indicate that
the value is absent. If the `path` of the claim metadata object selects more than
one value, the consuming application should reject and not render the SVG template.

The example in (#example-svg-template) shows a minimal SVG with one placeholder
using the `svg_id` value `address_street_address` which is defined in the
example in (#ExampleTypeMetadata).

```xml
<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100">
  <text x="10" y="20">
    Street address: {{address_street_address}}
  </text>
</svg>
```
Figure: Example SVG Template with Placeholder {#example-svg-template}

See (#svg-rendering-sec) for SVG template rendering security considerations.

### Extending Display Metadata {#display-metadata-extends}

When an SD-JWT VC type extends another type as described in
(#extending-type-metadata), the `display` metadata remains valid for the
inheriting type unless that type defines its own `display` property, in which
case the original display metadata is ignored.

Note that this does not affect the `display` properties in the claim metadata.
Rules for these are defined in (#claim-metadata-extends).

## Claim Metadata {#claim-metadata}

The `claims` property is an array of objects that provides per-claim metadata. Each object identifies which claim or set of claims in the credential is being described (`path`), and can specify how that claim is presented to end users (`display`), whether it is required to be included by the Issuer (`mandatory`), whether it is selectively disclosable (`sd`), and, for SVG rendering, which placeholder refers to it (`svg_id`).

The array MAY contain an object for each claim that is supported by the type.
Each object contains the following properties:

- `path`: An array indicating the claim or claims that are being addressed, as
  described below. This property is REQUIRED.
- `display`: An array containing display information for the claim or claims that are being addressed, as
  described in (#claim-display-metadata). This property is OPTIONAL.
- `mandatory`: A boolean indicating that the claim must be present in the issued
  credential. This property is OPTIONAL. If omitted, the default value is `false`. See
  (#claim-mandatory-metadata) for details.
- `sd`: A string indicating whether the claim is selectively disclosable, as
  described in (#claim-selective-disclosure-metadata). This property is OPTIONAL.
- `svg_id`: A string defining the ID of the claim for reference in the SVG
  template, as described in (#svg-rendering). The ID MUST be unique within the
  type metadata. It MUST consist of only alphanumeric characters and underscores
  and MUST NOT start with a digit. It MUST NOT be used in a claim metadata object
  whose `path` contains a `null` component, since such a `path` can select more than
  one value. This property is OPTIONAL.

When a Consumer processes Type Metadata for an SD-JWT VC, the `claims` property MUST be an array of objects, and each of these objects MUST conform to the definitions of the `path`, `mandatory`, and `sd` properties in this section and its subsections; otherwise, claim metadata processing fails.
Other properties, including `display` and `svg_id`, do not cause claim metadata processing to fail.
Properties that are not understood are ignored as defined in (#type-metadata-format).

When a Holder or Verifier processes claim metadata for an SD-JWT VC, it MUST validate the processed SD-JWT payload against the claim metadata in the Type Metadata after applying any extensions as described in (#claim-metadata-extends).
Claim metadata validation fails if any of the following applies:

* Processing a `path` results in an error as defined in (#claim-path).
* The Holder or Verifier can determine that a claim addressed by a claim metadata object with `mandatory` set to `true` was not included in the issued credential (see (#claim-mandatory-metadata)).
* A claim selected by a claim metadata object's `path` is not selectively disclosable as required by its `sd` value (see (#claim-selective-disclosure-metadata)).

Whether a mandatory claim was included can be determined by a Holder that has all Disclosures by evaluating the `path` against the complete Unsecured Payload.
A Verifier MUST NOT treat absence of a selectively disclosable claim from a presentation as evidence that the Issuer failed to include a mandatory claim.

When evaluating a `path` for this validation, the following applies:

* A claim is selectively disclosable at a path if it is directly represented as a Disclosure for an object property or array element in the SD-JWT; it is not selectively disclosable solely because one of its ancestors is.
* Non-negative integer and `null` components of a `path` are evaluated against the array as issued, counting array elements that are not disclosed and are therefore absent from the processed SD-JWT payload (see (#claim-path)).
* If a `path` selects an array element that is not disclosed, that element was included in the issued credential and is selectively disclosable; its contents are unknown, so any deeper `path` components select no claims.

Performing this validation requires the Holder or Verifier to retain sufficient information during SD-JWT processing, including the positions of array elements that are not disclosed.
See (#processing-type-metadata) for the consequences of claim metadata processing and validation failures.

### Claim Path {#claim-path}

The `path` property MUST be a non-empty array of strings, `null` values, or
non-negative integers. It is used to select a particular claim in the credential
or a set of claims. A string indicates that the respective key is to be
selected, a `null` value indicates that all elements of the currently selected
array(s) are to be selected, and a non-negative integer indicates that the
respective index in an array is to be selected.

#### Example

(#example-credential-for-claim-path) shows a reduced example of a credential.

```json
{
  "vct": "https://betelgeuse.example.com/education_credential/v42",
  "name": "Arthur Dent",
  "address": {
    "street_address": "42 Market Street",
    "city": "Milliways",
    "postal_code": "12345"
  },
  "degrees": [
    {
      "type": "Bachelor of Science",
      "university": "University of Betelgeuse"
    },
    {
      "type": "Master of Science",
      "university": "University of Betelgeuse"
    }
  ],
  "nationalities": ["British", "Betelgeusian"]
}
```
Figure: Example Credential for Claim Path {#example-credential-for-claim-path}

The following shows examples of `path` values and the respective selected
claims in the credential above:

- `["name"]`: The claim `name` with the value `Arthur Dent` is selected.
- `["address"]`: The claim `address` with its subclaims as the value is selected.
- `["address", "street_address"]`: The claim `street_address` with the value
  `42 Market Street` is selected.
- `["degrees", null, "type"]`: All `type` claims in the `degrees` array are
  selected.

The example in (#ExampleTypeMetadata) shows how the `path` can be used to
address arrays and their elements.

#### Processing of `path`

In detail, the array components of `path` are processed from left to right as follows:

1. Select the root element of the credential, i.e., the top-level JSON object.
2. Process the `path` components from left to right:
    1. If the `path` component is a string, select the element in the respective
       key in the currently selected element(s). If any of the currently
       selected element(s) is not an object, abort processing and return an
       error. If the key does not exist in an element currently selected,
       remove that element from the selection.
    2. If the `path` component is `null`, select all elements of the currently
       selected array(s). If any of the currently selected element(s) is not an
       array, abort processing and return an error.
    3. If the `path` component is a non-negative integer, select the element at
       the respective index in the currently selected array(s). If any of the
       currently selected element(s) is not an array, abort processing and
       return an error. If the index does not exist in a selected array, remove
       that array from the selection.
3. If the set of elements currently selected is empty, the result of processing
   is the empty set.

The result of the processing is the set of elements to which the respective
claim metadata applies.

The `path` property MUST point to the respective claim as if the payload was
complete and conformant to the Type Metadata with all selectively disclosable
claims disclosed. For a claim metadata object with `mandatory` set to `true` (see
(#claim-mandatory-metadata)), processing the `path` against such a complete payload
MUST NOT remove any element from the selection in step 2 above; that is, every
object traversed contains the respective key and every array traversed contains the
respective index. A missing intermediate key or index therefore means that a
mandatory claim is absent. A `null` component applied to an empty array selects
nothing without violating this requirement. That means that a
consuming application which does not have access to all disclosures may not be
able to identify the claim which is being addressed.

Note: This specification intentionally does not use JSON Pointer [@?RFC6901] for
selecting claims, as JSON Pointer requires string parsing and does not support
wildcard selection of array elements. It does not use JSON Path [@?RFC9535] as
that introduces a considerable complexity and brings in many features which
are not needed for the use case of selecting claims in a credential. There are
also security concerns with some implementations.

### Claim Display Metadata {#claim-display-metadata}

The `display` property is an array containing display information for the
claim. The array contains an object for each locale that is supported by
the type. The consuming application uses the object containing the language tag
it considers most appropriate for the user.

The objects in the array have the following properties:

- `locale`: A language tag as defined in Section 2 of [@!RFC5646]. This property is REQUIRED.
- `label`: A human-readable label for the claim, intended for end users. This
  property is REQUIRED.
- `description`: A human-readable description for the claim, intended for end
  users. This property is OPTIONAL.
- `dir`: The base text direction of the human-readable string values in this object,
  such as `label` and `description`, and in nested objects, with the same values and
  semantics as the `dir` property in (#display-metadata). This property is OPTIONAL.

The considerations on the display direction of human-readable string values in
(#display-metadata) apply to claim display objects as well.

See (#example-type-metadata) in (#ExampleTypeMetadata) for an example that includes claim display metadata.

### Claim Mandatory Metadata {#claim-mandatory-metadata}

The `mandatory` property is a boolean indicating that, if set to `true`, the
claim MUST be included in the credential by the Issuer. If the value is `false`
or omitted, the claim is considered optional for the Issuer to include. A claim
that is `mandatory` can nonetheless be selectively disclosable, as described in
(#claim-selective-disclosure-metadata).

### Claim Selective Disclosure Metadata {#claim-selective-disclosure-metadata}

The `sd` property is a string indicating whether the claim is selectively
disclosable. The following values are defined:

- `always`: The Issuer MUST make the claim selectively disclosable.
- `allowed`: The Issuer MAY make the claim selectively disclosable.
- `never`: The Issuer MUST NOT make the claim selectively disclosable.

If omitted, the default value is `allowed`. It is RECOMMENDED to use
either `always` or `never` to avoid ambiguity.

See (#example-type-metadata) in (#ExampleTypeMetadata) for an example that includes claim selective disclosure metadata.

### Extending Claim Metadata {#claim-metadata-extends}

When an SD-JWT VC type extends another type as described in
(#extending-type-metadata), all claim metadata from the extended type MUST be
respected and are inherited by the child type unless it is overridden by the
child type as defined in the following.

If the child type defines claim metadata with the same `path` as in the extended
type, the child type's properties are combined with those of the extended type,
with the child type's properties taking precedence. Limitations to this rule are
defined for `sd` and `mandatory` in (#claim-metadata-extends-limitations).

The contents of properties are never merged (e.g., if the base `display`
property contains two locale objects and the extending type contains one, the
resulting `display` property will contain only the one object defined for the
child type).

Note: The rule for overriding claim metadata is different from the one for display
metadata described in (#display-metadata-extends). This ensures that Consumers
can rely on the claim metadata defined in the extended type while still allowing
display customization for the visual representation of the credential.

#### Limitations for `sd` and `mandatory` {#claim-metadata-extends-limitations}

An extending type can specify an `sd` property for a claim that is marked as
`allowed` in the extended type (or where `sd` was omitted), changing it to either `always` or `never`.
However, it MUST NOT change a claim that is marked as `always` or `never` in the extended
type to a different value.

Similarly, an extending type can set the `mandatory` property of a claim that is
optional in the extended type to `true`, but it MUST NOT change a claim that is
`mandatory` in the extended type to `false`.

#### Example for Extending Type Metadata

The base type metadata document for this example is shown in (#example-base-type-metadata).

```json
{
  "vct": "https://example.com/base-type-metadata",
  "claims": [
    {
      "path": ["name"],
      "display": [{"label": "Full Name", "locale": "en"}]
    },
    {
      "path": ["address", "city"],
      "display": [{"label": "City", "locale": "en"}]
    }
  ]
}
```
Figure: Example Base Type Metadata Document {#example-base-type-metadata}

The extending type metadata document is shown in (#example-child-type-metadata).

```json
{
  "vct": "https://example.com/custom-type-metadata",
  "extends": "https://example.com/base-type-metadata",
  "claims": [
    {
      "path": ["address", "city"],
      "display": [{"label": "Town", "locale": "en"}]
    },
    {
      "path": ["nationalities"],
      "display": [{"label": "Nationalities", "locale": "en"}]
    }
  ]
}
```
Figure: Example Child Type Metadata Document {#example-child-type-metadata}

In this example, the child type inherits the `name` claim metadata from the base type, but overrides the `address.city` claim metadata with its own definition. It also adds a new claim metadata for `nationalities`. The final effective claim metadata for the child type is shown here in (#effective-claim-metadata-child-type):

```json
{
  "claims": [
    {
      "path": ["name"],
      "display": [{"label": "Full Name", "locale": "en"}]
    },
    {
      "path": ["address", "city"],
      "display": [{"label": "Town", "locale": "en"}]
    },
    {
      "path": ["nationalities"],
      "display": [{"label": "Nationalities", "locale": "en"}]
    }
  ]
}
```
Figure: Effective Claim Metadata for Child Type {#effective-claim-metadata-child-type}

## Processing Type Metadata {#processing-type-metadata}

This specification does not require every Holder or Verifier to process Type Metadata; whether Type Metadata is processed is determined by the Holder's or Verifier's policy and, where applicable, ecosystem rules.
A Holder or Verifier typically processes Type Metadata after the processed SD-JWT payload is available, as described in (#vc-sd-jwt-verification-and-processing).

If Type Metadata is processed, it MUST be fully processed, including any extended types (see (#extending-type-metadata)), before its contents are used for validation, display, rendering, or acceptance decisions.
If the Type Metadata after applying any extensions contains claim metadata, the Holder or Verifier MUST process and validate the claim metadata as defined in (#claim-metadata).
If claim metadata processing or validation fails, the SD-JWT VC MUST be rejected.

If Type Metadata processing is required by policy or ecosystem rules and the Holder or Verifier cannot retrieve or process the applicable Type Metadata, the SD-JWT VC MUST be rejected.


# Integrity of Referenced Documents {#document-integrity}

This section defines how integrity can be asserted for documents
referenced by an SD-JWT VC and its Type Metadata. For references such as
vct, extends, and uri, a corresponding `#integrity` value can be used to
identify the expected content of the retrieved document. If such an
integrity value is present, the Consumer verifies that the retrieved
document matches it before processing that document.

The `vct` claim in the SD-JWT VC as defined in (#claims) and various URIs in the
Type Metadata MAY be accompanied by a respective item suffixed with
`#integrity`, in particular:

 * `extends` as defined in (#extending-type-metadata), and
 * `uri` as used in three places in (#rendering-metadata).

The value MUST be an "integrity metadata" string as defined in Section 3 of
[@!W3C.SRI]. This specification uses [@!W3C.SRI] only for the syntax of that
string and the identification of the hash algorithms; the verification
procedure is defined in the following.

If an integrity property is present for a claim or metadata property, the
Consumer of the referenced document MUST verify the integrity of the retrieved
document as follows: The Consumer computes the digest of the octets of the
retrieved document using the hash algorithm identified in the integrity
metadata and compares the result, after base64 decoding, octet-for-octet with
the digest value carried in the integrity metadata. If the integrity metadata
contains multiple hash expressions, the Consumer MUST use the hash expressions
with the strongest hash algorithm it supports; verification succeeds if the
computed digest matches the digest value of any of those hash expressions.
If verification fails, or if the Consumer supports none of the hash algorithms
used in the integrity metadata, the retrieved document MUST be rejected and
MUST NOT be processed further.

Note that the verification procedure above is defined independently of the
response verification algorithm in [@!W3C.SRI]. That algorithm is specified in
terms of browser Fetch responses and makes integrity validation contingent on
the response being same-origin or CORS-eligible, which does not apply to the
retrieval mechanisms defined in this specification. Consequently, servers are
not required to support CORS for the referenced documents, and Consumers MUST
NOT make the verification result dependent on CORS response header fields.


# Security Considerations {#security-considerations}

The security considerations in the SD-JWT specification
[@!RFC9901] apply to this specification.
Additionally, the following security considerations need to be taken into
account when using SD-JWT VCs:

## Server-Side Request Forgery {#ssrf}

The URLs dereferenced according to this specification, e.g., for the JWT VC
Issuer Metadata configuration, the JWK Set referenced by `jwks_uri`, Type
Metadata, and rendering resources, are derived from untrusted input such as the
`iss` and `vct` claim values of a received SD-JWT VC. Similar to other metadata
endpoints, these URLs MUST be considered untrusted values and could be a vector
for Server-Side Request Forgery (SSRF) attacks.

Before making a request to any of these URLs, including every redirect target
as described in (#http-retrieval), the Consumer MUST validate the URL to
ensure that it is a valid HTTPS URL and that it does not point to resources
an issuer cannot access (e.g., resources internal to the Consumer).
Such resources include, in particular, hosts with addresses
from the IANA IPv4 and IPv6 Special-Purpose Address Registries
[@IANA.IPv4-Special-Registry] [@IANA.IPv6-Special-Registry] that are not
globally reachable (such as loopback, link-local, and private-use address
ranges) as well as hosts that are only reachable from within the Consumer's
network. Validation requires ensuring that the host part of the URL does not
address an internal service (by IP address or an internal host name) and that,
if an external DNS name is used, the resolved DNS name does not point to an
internal IP address.

The requirements in (#http-retrieval) to perform each retrieval in a
time-bound and size-bound manner and to validate the response content before
processing it also serve to limit the impact of SSRF and denial-of-service
attacks.

Additional considerations can be found in [@OWASP_SSRF].

## Serving Documents and Rendering Resources {#serving-documents}

The documents and resources defined in this specification are served over
HTTPS and therefore also remain reachable by web browsers and other clients
that do not implement this specification. To limit the risk of these documents
and resources being misinterpreted or used as active content in such contexts
(see Section 4.13 of [@?RFC9205]), Issuers and Publishers should include an
`X-Content-Type-Options: nosniff` response header field to prevent clients
from interpreting a response as a different media type than declared, and
should include a restrictive `Content-Security-Policy` response header field
(e.g., `default-src 'none'`) so that content such as SVG templates is not
granted access to active content capabilities when opened directly in a
browser.

## Ecosystem-specific Public Key Verification Methods {#ecosystem-verification-rules}

When defining ecosystem-specific rules for resolution and verification of the public key,
as outlined in (#key-stuff), it is critical that those rules maintain the integrity of the
relationship between the Issuer of the SD-JWT VC, as identified by the key discovery and
validation mechanism in use, for example by the `iss` value or by the end-entity certificate
of the `x5c` header parameter, and the public keys of the Issuer.

A Verifier MUST ensure that for any given Issuer, an attacker cannot influence
the type of verification process used. Otherwise, an attacker could attempt to make
the Verifier use a verification process not intended by the Issuer, allowing the
attacker to potentially manipulate the verification result to their advantage.

A key discovery and validation mechanism authenticates only its own inputs. Under the
Inline X.509 Certificates mechanism, any holder of a certificate under a permitted trust
anchor can include an arbitrary `iss` value; under the JWT VC Issuer Metadata mechanism,
an `x5c` header parameter has not been validated against a trust anchor and does not
identify the Issuer. Recipients that
pass the processed SD-JWT payload to other components therefore convey the Issuer
identity established by the mechanism in use (see (#key-stuff)).

## Circular "extends" Dependencies of Types {#circular-extends}

A type MUST NOT extend another type that extends (either directly or with steps
in-between) the first type. This would result in a circular dependency that
could lead to infinite recursion when retrieving and processing the metadata.

Consumers MUST detect such circular dependencies and reject the
credential.

## Robust Retrieval of Type Metadata {#robust-retrieval}

In (#retrieving-type-metadata), various methods for distributing and retrieving
metadata are described. Methods relying on a network connection may fail due to
network issues or unavailability of a network connection due to offline usage of
credentials, temporary server outages, or denial-of-service attacks on the
metadata server.

Consumers should therefore implement a local cache as described in
(#retrieval-from-local-cache) if possible. Such a cache can be populated with metadata before
the credential is used.

These measures allow the Consumers to continue to function even if
the metadata server is temporarily unavailable and avoid privacy issues as
described in (#privacy-preserving-retrieval-of-type-metadata).

## Risks Associated with Textual Information {#risks-textual-information}

Some claims in the SD-JWT VC and properties in the Type Metadata, e.g., `display`, allow issuers and providers of metadata to
specify human-readable information. These can contain arbitrary textual information that
may be displayed to end users and developers. To ensure that maliciously
crafted information cannot be used to compromise the security of the application
or the privacy of the user, the following considerations apply:

- The consuming application MUST ensure that the text is properly escaped before
  displaying it to the user or transferring it into other contexts. For example,
  if the data is displayed in an HTML document, the text MUST be properly
  escaped to prevent Cross-Site Scripting (XSS) attacks.
- The consuming application MUST ensure that the display of the user interface
  elements cannot be distorted by overly long text or special characters.

## Credential Type Extension and Issuer Authorization {#type-extension-issuer-authorization}

When processing credentials, it is important to recognize that the ability to extend or reference
an existing credential type (e.g., a well-known identifier such as `urn:example:eudi:pid`) does not
confer any implicit authorization to issue credentials of that type or its extensions. In particular:

- **Issuer Authorization**: Verifiers and Holders MUST NOT assume that any issuer who issues a credential extending a known type is authorized to do so. The mere presence of an extension or reference to a recognized type (e.g., a national type `urn:example:de:pid` extending a European PID type) does not validate the issuer's authority.
- **Rogue Issuers**: Attackers may issue credentials with types that extend or mimic legitimate types (e.g., `urn:example:attacker:pid` extending `urn:example:eudi:pid`). Such credentials MUST NOT be accepted solely based on their type hierarchy or extension relationship.
- **Processing Rules**: Implementations MUST verify the issuer's authorization independently of the credential type or its extensions. This typically involves checking the issuer's identity, trust status, and any relevant accreditation or registry before accepting a credential.

Verifiers and Holders MUST implement explicit checks for issuer authorization and MUST NOT rely on type extension as a proxy for trust or legitimacy. Credential acceptance decisions MUST be based on both the credential type and the verified authority of the issuer.

The same considerations apply to the additional types asserted via the `aka_vcts`
claim defined in (#aka-vcts-claim). These types are asserted by the Issuer in the
same way as the type in the `vct` claim.
Verifiers and Holders therefore MUST NOT treat the presence of a type in the `aka_vcts`
claim as evidence that the Issuer is authorized to issue credentials of, or derived
from, that type.

## Trust in Type Metadata

Type Metadata associated with an SD-JWT VC, e.g., rendering metadata, is asserted by the Publisher of the Type Metadata and trust in this metadata depends on the trust relationship between its Publisher and the Consumer. A Consumer MUST NOT assume that Type Metadata is accurate or meaningful unless the Publisher is recognized as authoritative for the type in question.

Ecosystems should define governance or accreditation mechanisms that specify which Publishers are authorized to provide Type Metadata for specific verifiable digital credential types and under what conditions such metadata can be relied upon.

Consumers should treat with reduced trust any Type Metadata if the Publisher is not accredited or otherwise trusted within the applicable ecosystem.

## Use of Data URIs for Claim Types

The use of data URIs allows embedding of data directly within credential payloads. Implementations should treat data URIs as untrusted input at the processing and rendering layer and apply appropriate validation and handling. Failure to properly escape, sanitize or constrain their use can lead to security issues such as unintended code execution, resource exhaustion, or misuse of embedded content. Implementations should restrict the set of accepted media types, enforce reasonable size and content limits, and avoid dereferencing or interpreting data URIs in ways that could execute or render active content, consistent with their overall security model.

## SVG Rendering {#svg-rendering-sec}

When rendering an SVG template as described in (#svg-rendering), a consuming application MUST ensure that
malicious metadata providers or issuers cannot inject executable code into the SVG
template and thereby compromise the security of the consuming application. The
consuming application MUST NOT execute any code in the SVG template. If code
execution cannot be prevented reliably, the SVG display MUST be sandboxed.

Furthermore, similar to retrieval of other metadata resources as
discussed in (#privacy-preserving-retrieval-of-type-metadata),
consuming applications need to ensure that references to external
resources (images, etc.) from within the SVG cannot be used to track users or
the usage of credentials.

# Privacy Considerations {#privacy-considerations}

The privacy considerations in the SD-JWT specification
[@!RFC9901] apply to this specification.
Additionally, the following privacy considerations need to be taken into
account when using SD-JWT VCs.

## Unlinkability

The privacy considerations in Section 10.1 of [@!RFC9901] apply, especially to the `cnf` claim.

## Verifiable Digital Credential Type Identifier

Issuers and Holders have to be aware that while this specification supports selective
disclosure of claims of a given SD-JWT VC, the `vct` claim is not selectively disclosable.
In certain situations this could lead to unwanted leakage of additional context information.

In general, Issuers are advised to choose `vct` values following data minimization principles.
For example, government Issuers issuing an SD-JWT VC to their citizens to enable them to prove their age,
might consider using a `vct` value that does not allow third-parties to infer additional personal information
about the Holder or the Subject, e.g., country of residency or citizenship.

Additionally, Holders have to be informed that, besides the actual requested claims, the
`vct` information is shared with the Verifier.

The same considerations apply to the `aka_vcts` claim, which is also not
selectively disclosable and reveals the additional types of the
credential.

## Issuer Phone-Home

A malicious Issuer can choose the Issuer identifier of the SD-JWT VC to enable tracking
the usage behavior of the Holder if the Issuer identifier is Holder-specific and if the
resolution of the key material to verify the Issuer-signed JWT requires the Verifier
to phone home to the Issuer.

For example, a malicious Issuer could generate a unique value for the Issuer identifier
per Holder, e.g., `https://example.com/issuer/holder-1234` and host the JWT VC Issuer Metadata.
The Verifier would create an HTTP GET request to the Holder-specific well-known URI
when the SD-JWT VC is verified. This would allow the malicious Issuer to keep track where
and how often the SD-JWT VC was used.

Verifiers are advised to establish trust in an SD-JWT VC by pinning specific Issuer identifiers
and should monitor suspicious behavior such as frequent rotation of those identifiers.
If such behavior is detected, Verifiers are advised to reject SD-JWT VCs issued by those
Issuers and not to retrieve associated metadata.
Holders are similarly advised to exercise caution with SD-JWT VCs if they contain unexpected or easily correlatable information
in the Issuer identifier.

Another related concern arises from the use of confirmation methods in the cnf claim that involve retrieving key material from a remote source, especially if that source is controlled by the issuer. This includes, but is not limited to, the use of the x5u parameter in JWKs ([@!RFC7517, section 4.6]), the jku parameter ([@!RFC7800, section 3.5]), and cases where a URL is used in the kid parameter ([@!RFC7800, section 3.4]). Future confirmation methods may also introduce remote retrieval mechanisms. Issuers are advised not to issue SD-JWT VCs with such cnf methods, and Verifiers and Holders are advised not to follow or resolve remote references for key material in the cnf claim. Only confirmation methods that do not require remote retrieval of key material should be supported.

## Privacy-Preserving Retrieval of Type Metadata {#privacy-preserving-retrieval-of-type-metadata}

In (#retrieving-type-metadata), various methods for distributing and retrieving
Type Metadata are described. For methods which rely on a network connection to a
URL (e.g., provided by an Issuer), the Issuer and other third parties may be able
to track the usage of a credential by observing requests to the Type Metadata URL.
The same applies to the retrieval of rendering resources such as logos,
background images, and SVG templates referenced from Type Metadata as
described in (#rendering-metadata).

Consumers should prefer methods for retrieving Type Metadata and the resources
it references that do not leak information about the usage of a credential to
third parties. The caching recommendations in (#robust-retrieval) apply and
potentially identifying information about the Holder or Consumer should not
be included in any request to retrieve such resources (e.g., in HTTP headers).


<reference anchor="IANA.well-known" target="https://www.iana.org/assignments/well-known-uris">
    <front>
      <title>Well-Known URIs</title>
      <author>
        <organization>IANA</organization>
      </author>
    <date/>
    </front>
</reference>

<reference anchor="OWASP_SSRF" target="https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html">
  <front>
    <author fullname="OWASP"></author>
    <title>Server Side Request Forgery Prevention Cheat Sheet</title>
  </front>
</reference>

<reference anchor="UAX9" target="https://www.unicode.org/reports/tr9/">
  <front>
    <title>Unicode Standard Annex #9: Unicode Bidirectional Algorithm</title>
    <author><organization>Unicode Consortium</organization></author>
  </front>
</reference>

<reference anchor="W3C.SRI" target="https://www.w3.org/TR/2016/REC-SRI-20160623/">
    <front>
        <author initials="D." surname="Akhawe" fullname="Devdatta Akhawe">
            <organization>
                <organizationName>Dropbox, Inc.</organizationName>
            </organization>
        </author>
        <author initials="F." surname="Braun" fullname="Frederik Braun">
            <organization>
                <organizationName>Mozilla</organizationName>
            </organization>
        </author>
        <author initials="F." surname="Marier" fullname="François Marier">
            <organization>
                <organizationName>Mozilla</organizationName>
            </organization>
        </author>
        <author initials="J." surname="Weinberger" fullname="Joel Weinberger">
            <organization>
                <organizationName>Google, Inc.</organizationName>
            </organization>
        </author>
        <title>Subresource Integrity</title>
        <date day="23" month="June" year="2016"/>
    </front>
</reference>

<reference anchor="EUDIW.ARF" target="https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/releases">
  <front>
    <author fullname="European Commission"></author>
    <title>The European Digital Identity Wallet Architecture and Reference Framework</title>
  </front>
</reference>

<reference anchor="W3C.CSS-COLOR" target="https://www.w3.org/TR/css-color-3">
  <front>
    <title>CSS Color Module Level 3</title>
    <date day="18" month="January" year="2022"/>
    <author initials="T." surname="Çelik" fullname="Tantek Çelik">
      <organization>
        <organizationName>Mozilla Corporation</organizationName>
      </organization>
    </author>
    <author initials="C." surname="Lilley" fullname="Chris Lilley">
      <organization>
        <organizationName>W3C</organizationName>
      </organization>
    </author>
    <author initials="L. D." surname="Baron" fullname="L. David Baron">
      <organization>
        <organizationName>W3C Invited Experts</organizationName>
      </organization>
    </author>
  </front>
</reference>

<reference anchor="NIST-BLOG.VDCE" target="https://www.nist.gov/blogs/cybersecurity-insights/digital-identities-getting-know-verifiable-digital-credential-ecosystem">
    <front>
        <author fullname="Bill Fisher"/>
        <author fullname="Ryan Galluzzo"/>
        <title>Digital Identities: Getting to Know the Verifiable Digital Credential Ecosystem</title>
        <date day="13" month="November" year="2024"/>
    </front>
</reference>

<reference anchor="IANA.MediaTypes" target="https://www.iana.org/assignments/media-types/media-types.xhtml">
  <front>
    <author fullname="IANA"></author>
    <title>Media Types</title>
  </front>
</reference>

<reference anchor="IANA.JWT" target="https://www.iana.org/assignments/jwt">
 <front>
  <title>JSON Web Token Claims</title>
  <author><organization>IANA</organization></author>
</front>
</reference>

<reference anchor="IANA.IPv4-Special-Registry" target="https://www.iana.org/assignments/iana-ipv4-special-registry">
 <front>
  <title>IANA IPv4 Special-Purpose Address Registry</title>
  <author><organization>IANA</organization></author>
 </front>
</reference>

<reference anchor="IANA.IPv6-Special-Registry" target="https://www.iana.org/assignments/iana-ipv6-special-registry">
 <front>
  <title>IANA IPv6 Special-Purpose Address Registry</title>
  <author><organization>IANA</organization></author>
 </front>
</reference>

<reference anchor="W3C.SVG" target="https://www.w3.org/TR/2011/REC-SVG11-20110816/">
  <front>
    <title>Scalable Vector Graphics (SVG) 1.1 (Second Edition)</title>
    <author fullname="Erik Dahlström" surname="Dahlström"/>
    <author fullname="Patrick Dengler" surname="Dengler"/>
    <author fullname="Anthony Grasso" surname="Grasso"/>
    <author fullname="Chris Lilley" surname="Lilley"/>
    <author fullname="Cameron McCormack" surname="McCormack"/>
    <author fullname="Doug Schepers" surname="Schepers"/>
    <author fullname="Robert Longson" surname="Longson"/>
    <date month="August" year="2011"/>
  </front>
  <seriesInfo name="World Wide Web Consortium Recommendation" value="REC-SVG11-20110816"/>
</reference>

# IANA Considerations

## JSON Web Token Claims Registration

This specification requests registration of the following Claims in the
IANA "JSON Web Token Claims" registry [@IANA.JWT] established by [@!RFC7519].

- Claim Name: "vct"
- Claim Description: Verifiable digital Credential Type identifier
- Change Controller: IETF
- Specification Document(s): [[ (#type-claim) of this specification ]]
<br/>
- Claim Name: "vct#integrity"
- Claim Description: SD-JWT VC vct claim "integrity metadata" value
- Change Controller: IETF
- Specification Document(s): [[ (#document-integrity) of this specification ]]
<br/>
- Claim Name: "aka_vcts"
- Claim Description: Additional types of the verifiable digital credential
- Change Controller: IETF
- Specification Document(s): [[ (#aka-vcts-claim) of this specification ]]

## Media Type Registration

This section requests registration of the `application/dc+sd-jwt` media type in
the "Media Types" registry [@IANA.MediaTypes].

* Type name: `application`
* Subtype name: `dc+sd-jwt`
* Required parameters: n/a
* Optional parameters: n/a
* Encoding considerations: binary; SD-JWT VC values are encoded as a series of base64url-encoded values (some of which may be the empty string) separated by period ('.') and tilde ('~') characters.
* Security considerations: See Security Considerations in (#security-considerations).
* Interoperability considerations: n/a
* Published specification: [[ this specification ]]
* Applications that use this media type: Applications that issue, present, and verify SD-JWT-based Verifiable Digital Credentials.
* Fragment identifier considerations: n/a
* Additional information:
  - Magic number(s): n/a
  - File extension(s): n/a
  - Macintosh file type code(s): n/a
* Person & email address to contact for further information: Oliver Terbu <oliver.terbu@mattr.global>
* Intended usage: COMMON
* Restrictions on usage: none
* Author: Oliver Terbu <oliver.terbu@mattr.global>
* Change controller: IETF

## Well-Known URI Registration

This specification requests the well-known URI defined in (#jwt-vc-issuer-metadata)
in the IANA "Well-Known URIs" registry [@IANA.well-known] as described in
[@!RFC8615].

* URI suffix: jwt-vc-issuer
* Change controller: IETF
* Specification document: [[ (#jwt-vc-issuer-metadata) of this specification ]]
* Related information: (none)
* Status: permanent

{backmatter}

# Examples

Important: The following examples are not normative and provided for
illustrative purposes only. In particular, neither the structure of the claims
nor the selection of selectively disclosable claims are normative.

Line breaks have been added for readability.

## Example Person Identification Data (PID) Credential {#ExamplePID}

This example shows how the artifacts defined in this specification could be used
to represent the identity information of a person from a fictional European
country. It leans on the concept of Person Identification Data (PID) as defined
in the "PID Rulebook" in [@EUDIW.ARF], but does not intend to fully comply with
that specification.

Key Binding is applied
using the Holder's public key passed in a `cnf` claim in the SD-JWT.

The information in (#citizen-info) about the citizen comprises the input data used by the Issuer:

<{{examples/03-pid/user_claims.json}}
Figure: Citizen's Information {#citizen-info}

The following in (#issued-sd-jwt3) is the issued SD-JWT:

<{{examples/03-pid/sd_jwt_issuance.txt}}
Figure: Issued SD-JWT {#issued-sd-jwt3}

(#sd-jwt-payload3) is the payload of that SD-JWT:

<{{examples/03-pid/sd_jwt_payload.json}}
Figure: SD-JWT Payload {#sd-jwt-payload3}

The digests in the SD-JWT payload reference the following Disclosures:

{{examples/03-pid/disclosures.md}}

(#presentation3) shows a presentation of the SD-JWT with a Key Binding JWT that discloses only nationality and the fact that the person is over 18 years old:

<{{examples/03-pid/sd_jwt_presentation.txt}}
Figure: Presented SD-JWT+KB {#presentation3}

(#kb-jwt-payload3) is the payload of a corresponding Key Binding JWT:

<{{examples/03-pid/kb_jwt_payload.json}}
Figure: Key Binding JWT Payload {#kb-jwt-payload3}

After validation, the Verifier will have the processed SD-JWT payload in (#verified-payload3) available for further handling:

<{{examples/03-pid/verified_contents.json}}
Figure: Processed SD-JWT Payload {#verified-payload3}

## Example Type Metadata {#ExampleTypeMetadata}

The following example for Type Metadata assumes an SD-JWT VC payload structured as follows in (#example-sd-jwt-vc-payload-for-type-metadata):

```json
{
  "vct": "https://betelgeuse.example.com/education_credential/v42",
  "vct#integrity":
    "sha256-2fbIS6p1VK+uu3D4isghWQ0HiX2bRfaNuHSLp5u3ANs=",
  "name": "Zaphod Beeblebrox",
  "address": {
    "street_address": "42 Galaxy Way",
    "city": "Betelgeuse City",
    "postal_code": "12345",
    "country": "Betelgeuse"
  },
  "degrees": [
    {
      "field_of_study": "Intergalactic Politics",
      "date_awarded": "2020-05-15"
    },
    {
      "field_of_study": "Space Navigation",
      "date_awarded": "2018-06-20"
    },
    {
      "field_of_study": "Quantum Mechanics",
      "date_awarded": "2016-07-25"
    }
  ]
}
```
Figure: SD-JWT VC Payload {#example-sd-jwt-vc-payload-for-type-metadata}

The Type Metadata for this SD-JWT VC could be defined as follows in (#example-type-metadata):

```json
{
  "vct": "https://betelgeuse.example.com/education_credential/v42",
  "name": "Betelgeuse Education Credential - Version 42",
  "description":
    "This is our education credential. Don't panic.",
  "extends":
    "https://galaxy.example.com/galactic-education-credential/v2",
  "extends#integrity":
    "sha256-ilOUJsTultOwLfz7QUcFALaRa3BP/jelX1ds04kB9yU=",
  "display": [
    {
      "locale": "en-US",
      "name": "Betelgeuse Education Credential",
      "description":
        "Education credential for all carbon-based life forms.",
      "rendering": {
        "simple": {
          "logo": {
            "uri":
              "https://betelgeuse.example.com/education-logo.png",
            "uri#integrity":
              "sha256-LmXfh+9cLlJNXN+TsMk+PmKjZ5t0WRL5ca/xGgX3c1U=",
            "alt_text": "Betelgeuse Ministry of Education logo"
          },
          "background_image": {
            "uri":
              "https://betelgeuse.example.com/background.png",
            "uri#integrity":
              "sha256-5sBT7mMLylHLWrrS/qQ8aHpRAxoraWVmWX6eUVMlrrA="
          },
          "background_color": "#12107c",
          "text_color": "#FFFFFF"
        },
        "svg_templates": [
          {
            "uri":
              "https://betelgeuse.example.com/credential-en.svg",
            "uri#integrity":
              "sha256-I4JcBGO7UfrkOBrsV7ytNJAfGuKLQh+e+Z31mc7iAb4=",
            "properties": {
              "orientation": "landscape",
              "color_scheme": "light",
              "contrast": "high"
            }
          }
        ]
      }
    },
    {
      "locale": "de-DE",
      "name": "Betelgeuse-Bildungsnachweis",
      "description":
        "Bildungsnachweis für kohlenstoffbasierte Lebensformen.",
      "rendering": {
        "simple": {
          "logo": {
            "uri":
              "https://betelgeuse.example.com/education-logo-de.png",
            "uri#integrity":
              "sha256-LmXfh+9cLlJNXN+TsMk+PmKjZ5t0WRL5ca/xGgX3c1U=",
            "alt_text":
              "Logo des Betelgeusischen Bildungsministeriums"
          },
          "background_image": {
            "uri":
              "https://betelgeuse.example.com/background-de.png",
            "uri#integrity":
              "sha256-9c/mAd0G1WaZOkU+lJNN/dACk3L+PmjZ5t0W5caxXfh="
          },
          "background_color": "#12107c",
          "text_color": "#FFFFFF"
        },
        "svg_templates": [
          {
            "uri":
              "https://betelgeuse.example.com/credential-de.svg",
            "uri#integrity":
              "sha256-I4JcBGO7UfrkOBrsV7ytNJAfGuKLQh+e+Z31mc7iAb4=",
            "properties": {
              "orientation": "landscape",
              "color_scheme": "light",
              "contrast": "high"
            }
          }
        ]
      }
    }
  ],
  "claims": [
    {
      "path": ["name"],
      "display": [
        {
          "locale": "de-DE",
          "label": "Vor- und Nachname",
          "description": "Der Name des/der Studierenden"
        },
        {
          "locale": "en-US",
          "label": "Name",
          "description": "The name of the student"
        }
      ],
      "sd": "always",
      "mandatory": true
    },
    {
      "path": ["address"],
      "display": [
        {
          "locale": "de-DE",
          "label": "Adresse",
          "description": "Adresse zum Zeitpunkt des Abschlusses"
        },
        {
          "locale": "en-US",
          "label": "Address",
          "description": "Address at the time of graduation"
        }
      ],
      "sd": "always"
    },
    {
      "path": ["address", "street_address"],
      "display": [
        {
          "locale": "de-DE",
          "label": "Straße"
        },
        {
          "locale": "en-US",
          "label": "Street Address"
        }
      ],
      "sd": "always",
      "svg_id": "address_street_address"
    },
    {
      "path": ["degrees"],
      "display": [
        {
          "locale": "de-DE",
          "label": "Abschlüsse",
          "description": "Abschlüsse des/der Studierenden"
        },
        {
          "locale": "en-US",
          "label": "Degrees",
          "description": "Degrees earned by the student"
        }
      ],
      "sd": "never"
    },
    {
      "path": ["degrees", null],
      "sd": "always"
    },
    {
      "path": ["degrees", null, "field_of_study"],
      "display": [
        {
          "locale": "de-DE",
          "label": "Studienfach"
        },
        {
          "locale": "en-US",
          "label": "Field of Study"
        }
      ],
      "sd": "never"
    },
    {
      "path": ["degrees", null, "date_awarded"],
      "display": [
        {
          "locale": "de-DE",
          "label": "Verleihungsdatum"
        },
        {
          "locale": "en-US",
          "label": "Date Awarded"
        }
      ],
      "sd": "always"
    }
  ]
}
```
Figure: Example Type Metadata Document {#example-type-metadata}

Note that in this example, there are four definitions affecting the `degrees` claim:

1. The `degrees` array itself is marked as `sd: never`, meaning the element `degrees` cannot be selectively disclosed and will always exist in the disclosed SD-JWT. Changing this to `sd: always` would mean that the `degrees` array itself is selectively disclosable.
2. Each item in the `degrees` array (denoted by `null` in the path) is marked as `sd: always`, meaning each degree object will be selectively disclosed as a whole.
3. The `field_of_study` property of each degree object is marked as `sd: never`, meaning that if the respective degree object is disclosed, the `field_of_study` property will always be included and cannot be hidden.
4. The `date_awarded` property of each degree object is marked as `sd: always`, meaning it is always selectively disclosable.


# Acknowledgements {#Acknowledgements}

We would like to thank
Aaron Parecki,
Albertus Geldenhuys,
Alen Horvat,
Andres Uribe,
Andrii Deinega,
Annabelle Kennedy,
Antun Jurkovikj,
Babis Routis,
Charles Eckel,
Christian Amsüss,
Christian Bormann,
Dan Moore,
Deb Cooley,
Denis Pinkas,
Éric Vyncke,
George J Padayatti,
Giuseppe De Marco,
Hannes Tschofenig,
Ketan Talaulikar,
Lukas J Han,
Lukasz Jaromin,
Leif Johansson,
Mahesh Jethanandani,
Mark Nottingham,
Michael B. Jones,
Mike Bishop,
Mike Prorock,
Ionuț Mihalcea,
Mirko Mollik,
Nas Til,
Nat Sakimura,
Orie Steele,
Paul Bastian,
Pavel Zarecky,
remcoschaar (GitHub user on behalf of ISO/IEC JTC1/SC 17/WG 10, the working group responsible for ISO/IEC 18013 and ISO/IEC 23220 series, as was agreed at its meeting on 14 October 2026),
Stefan Charsley,
Su-hyeon Forten Lee,
Tim Cappalli,
Timo Glastra,
Torsten Lodderstedt,
Tobias Looker, and
Kristina Yasuda
for their contributions (some of which substantial) to this draft and to the initial set of implementations.

# Document History

-28

* more in Confirmation Claim Independence about the RFC7800 update
* more bcp 14 key word usage improvements
* Shorten lines in the Type Metadata and SVG template examples that exceeded the line length limit, fix a typo in the German description in the Type Metadata example, and update the example `vct#integrity` values accordingly

-27

* Clarify that the types of an SD-JWT VC are those asserted in `vct` and `aka_vcts`; Type Metadata and `extends` do not establish further types for type matching, and the type in `vct` is not expected to extend the types listed in `aka_vcts`

-26

* Cite the IANA IPv4 and IPv6 Special-Purpose Address Registries instead of RFC 6890 in the SSRF considerations (Éric Vyncke's ballot comment)
* Remove a duplicate sentence in Section 2.2.2.2 (follow-up to Éric Vyncke's DISCUSS)

-25

* working on Éric Vyncke's Discuss on draft-ietf-oauth-sd-jwt-vc-23

-24

* Address IESG ballot comments on issuer key discovery: policy selects the mechanism when both `iss` and `x5c` are present, chain validation per RFC 7515 and RFC 5280, a certificate does not become a trust anchor by being in `x5c`, and inputs of a mechanism not in use (such as `iss` under `x5c`) do not identify the Issuer unless policy binds them
* Address Mike Bishop's Discuss on draft-ietf-oauth-sd-jwt-vc-23: (with DISCUSS and COMMENT) by updating RFC7800 plus other fixes
* some keyword fixes for Charles Eckel's No Objection on draft-ietf-oauth-sd-jwt-vc-23: (with COMMENT)

-23

* some minor fixes

-22

* Address Ketan Talaulikar's IESG ballot comments: use the term Verifiable Digital Credential for the `status` claim, state the RFC 7800 `sub`/`iss` departure neutrally, title the SD-JWT payload example figure correctly, align the claim display metadata text with the type display metadata text, use `urn:example` identifiers in the Security Considerations, align the media type registration with RFC 9901, and make the references to RFC 7515 and the Status List normative

-21

* Limit the claim metadata processing failure rule to the `claims` array and the `path`, `mandatory`, and `sd` properties; a non-conforming `display` or `svg_id` no longer results in the SD-JWT VC being rejected

-20

* say that anytime the `vct` type is derived from, extends, or is otherwise meant to be accepted as one or more general types, the Issuer should list them all in `aka_vcts`
  and Holders/Verifiers should consider them all when matching
* Address ARTART review: scope the media type requirement to where a media type is used and explain why there is no `aka_vcts#integrity`
* Note that the somewhat misguided RFC7800 requirement that either `sub` or `iss` be present in the JWT doesn't apply
* Address ARTART review: explain in the introduction how verifiability, the `vct` claim, Type Metadata and `aka_vcts` relate
* Fix a couple of example hash values
* Type Metadata identity: attempt to clarify value checking on retrieval of Type Metadata
* add 'or the Subject' to a sentence in Verifiable Digital Credential Type Identifier section to better reflect that the holder need not be the subject
* state that when both the `iss` claim and `x5c` header are present, there is no requirement they directly correspond
* clarify that x5c is from RFC7515 and has to be validated against a policy-permitted trust anchor
* Address ARTART review: an `svg_id` is not used with a `path` that can select more than one value, and the template is not rendered if it does
* remove a few superfluous subsection headings from the IANA Considerations
* Secdir review items:
  * align the "at least one of" text in 5.5.1.1 and 5.5.1.2.1
  * say not to render and SVG template when invalid XML characters are present in the claim values
  * add a ref to the privacy text in the (#svg-rendering-sec) in the security considerations section to the related privacy considerations (#privacy-preserving-retrieval-of-type-metadata)
  * try to qualify a bit more that the `path` points to a claim in a fully disclosed payload that's conformant with the type metadata
  * explicitly prohibit dot-segments in the path component, if present, of HTTPS URL based issuer identifiers used in Issuer Metadata retrieval
* Address ARTART review: note how the display direction of human-readable strings is determined
* Address ARTART review: add an optional `dir` property for the base text direction of display strings

-19


* Address HTTP Directorate review:
  * Added a general section on retrieving documents and resources via HTTP, covering HTTP/caching semantics (RFC 9110, RFC 9111), redirect handling, scheme requirements, and time-bound/size-bound retrieval for all URLs dereferenced per this specification
  * Describe successful metadata responses in terms of their content and media type instead of pinning the HTTP 200 status code
  * Base the caching rules on the HTTP caching model of RFC 9111, recommend explicit freshness lifetimes, and clarify that integrity-keyed indefinite caching is independent of response caching directives
  * Define the integrity verification procedure directly in this specification, using W3C SRI only for the syntax of the integrity metadata string and hash algorithm identification, and clarify that CORS is not required
  * Constrain rendering resource URIs to HTTPS URLs or data: URIs and apply the general retrieval and SSRF requirements to them and to the JWK Set referenced by jwks_uri
  * Generalize the SSRF considerations to all dereferenced URLs, including redirect targets, and define internal resources with reference to RFC 6890
  * Recommend nosniff and Content-Security-Policy response header fields when serving documents and rendering resources
  * Added a complete HTTP response example for JWT VC Issuer Metadata
  * Use the BCP 14 (RFC 8174) boilerplate and add a reference to RFC 3986 for URL components
  * Note privacy implications of retrieving rendering resources
* Be more explicit about JWS JSON serialization being not explicitly defined for SD-JWT VCs
* Address AD review:
  * Clarify that claims that must not be selectively disclosed includes their subclaims not being selectively disclosable
  * Remove: "Note that this draft used `vc+sd-jwt` as the value of the `typ` header from its inception in July 2023 until November 2024 when it was changed to `dc+sd-jwt` to avoid conflict with the `vc` media type name registered by the W3C's Verifiable Credentials Data Model draft. In order to facilitate a minimally disruptive transition, both `vc+sd-jwt` and `dc+sd-jwt` should be accepted as the value of the `typ` header for a reasonable transitional period."
  * Not use big 2119 language in the first paragraph of the Display Metadata section
  * Add a bit more explanation about aka_vcts
  * Add refs with URLs for the IANA registries for media types and JWT claims
  * Move SVG template rendering security stuff into a new security considerations subsection

-18

* Added the optional `aka_vcts` claim, conveying additional types of the credential.
* Update obsoleted reference, move IANA Considerations, fix long lines, other nits

-17

* Clarified when optional Type Metadata processing occurs and how ecosystem rules can require it, in a new Processing Type Metadata section.
* Require rejection when processed claim metadata is malformed or when `mandatory` or `sd` claim metadata does not match the credential.
* Clarified claim metadata validation for presentations: a Verifier must not treat absence of a selectively disclosable claim as a missing mandatory claim, and array positions in `path` account for array elements that are not disclosed.
* Moved the `vct#integrity` requirement to the general Type Metadata retrieval section.
* `path` processing yields an empty set instead of an error when no claims are selected.
* Updated the referenced document integrity wording.
* Editorial fixes.

-16

* shepherd review and resulting changes
* use key discovery and validation mechanism instead of Issuer Signature Mechanism
* moved Display Metadata and Claim Metadata to be subsections of SD-JWT VC Type Metadata

-15

* remove unnecessary Relationships to Other Documents section

-14

* State more explicitly that additional Issuer Signature Mechanisms can complement or override the defined mechanisms
* Add example of a vct value that is versioned (in the text)
* Use the three-word term Verifiable Digital Credential as consistently as possible throughout the document
* Update draft-ietf-oauth-selective-disclosure-jwt references to point to RFC 9901
* More consistent use of `application/json` content type and 200 status code when retrieving metadata
* Editorial improvements based on review feedback of -13
* Expand the example showing the vct claim
* Number and label the examples/figures
* Fix reference to Subresource Integrity document to point to W3C Recommendation version
* Move Privacy-Preserving Retrieval of Type Metadata section to Privacy Considerations where it belongs
* Move RFC 2397 to informative (only mentioned once and behind a SHOULD)
* Add line break between the two things in the JSON Web Token Claims Registration section
* Error responses both for JWT VC Issuer Metadata and Type Metadata retrieval now MUST use appropriate HTTP status codes
* Clarified that if an integrity property is present for a particular claim/property, the Consumer MUST verify the integrity of the retrieved document.
* Fixed the description of the claim metadata extension rules to correctly reflect the intended behavior.
* Added a note explaining the difference in overriding rules between claim metadata and display metadata when extending types.
* Merged section section 4 into section 3
* Replaced the term wallet with holder for consistency reasons

-13

* Updated svg_template to match pluralised appendix example

-12

* Change `lang` to `locale`. While `lang` is more accurate, `locale` is what has traditionally been used in OpenID Connect and later related specs.
* Remove JSON schema from Type Metadata
* Introduce optional mandatory property for claims
* Explicitly mention that Type Metadata can have additional stuff that has to be ignored if not understood
* Clarify that an SD-JWT VC doesn't contain a KB-JWT but rather might have an associated one (which makes it a SD-JWT+KB and Brian is still not sure about the term or these words, but it's where we've ended up)
* Remove the requirement to ignore unknown claims, as some applications may not want to follow this rule
* Fix cnf claim and JWK references and move them to normative
* List `vct` as one of the required values in type metadata and ensure that the use of the document integrity claims is clear
* Remove discussion of status and Status Provider from the Introduction
* Add a background_image property to the simple rendering aligned with the definition in OpenID4VCI
* Recommend to use `sd=always` or `sd=never` to avoid ambiguity and introduce rules for `sd` and `mandatory` when extending types
* Provide some guidance on versioning via the `vct` value
* Add security considerations for trust in type metadata
* Require data URIs for non-JSON types
* Require `x5c` to be in the protected header
* Clarify presentations of SD-JWT VC do not require KB
* Updated/expanded example for Type Metadata
* Be more consistent with style for lists of claims/parameters/properties
* Update PID example to make clear that it is not normative
* Clarification on processing of display metadata

-11

* Clarify extend support for claim metadata
* Add privacy concerns regarding the use of `x5u` parameter in JWKs and similar remote retrieval mechanisms
* Added a section on Credential Type Extension and Issuer Authorization.
* Fixed an inconsistency to the description of `display` attribute of claim metadata.
* add `vct#integrity` to the list of claims that cannot be selectively disclosed
* Drop explicit treatment of the glue type metadata document concept
* Editorial updates and fixes.
* State that when the `status` claim is present and using the `status_list` mechanism, the associated Status List Token has to be a JWT.
* `vct` datatype is now just a string

-10

* Rename 'Issuer-signed JWT Verification Key Validation' to 'Issuer Signature Mechanisms' and rework some text accordingly. Provide a web-based metadata resolution mechanism and an inline x509 mechanism. A DID-based mechanism is not explicitly provided herein but still possible via profile/extension. Be explicit that the employed Issuer Signature Mechanism has to be one that is permitted for the Issuer according to policy. Be more clear that one permitted Issuer Signature Mechanism is sufficient.
* Fix "[...]#integrity" claim values in examples (Subresource Integrity uses regular base64 encoding and some were wrong length)

-09

* Use SD-JWT KB in place of SD-JWT with Key Binding JWT
* Editorial changes
* Document reasons for not using JSON Pointer or JSON Path (Issue 267)
* Clarify that private claim names MAY be used
* Update PID Example
* Fix section numbering in a few SD-JWT references

-08

* Fix formatting issue introduced by the reintroduction of the DID paragraph in -07

-07

* Revert change from previous release that removed explicit mention of DIDs in the Issuer-signed JWT Verification Key Validation section
* Remove the requirement to insert a .well-known part for vct URLs
* fix section numbering in SD-JWT references to align with the latest -14 version

-06

* Update the anticipated media type registration request from `application/vc+sd-jwt` to `application/dc+sd-jwt`
* Tightened the exposition of the Issuer-signed JWT Verification Key Validation section
* Add the “Status” field for the well-known URI registration per IANA early review

-05

* Include display and claim type metadata
* Added example for type metadata
* Clarify, add context, or otherwise improved the examples

-04

* update reference to IETF Status List
* Include Type Metadata
* Include schema Type Metadata
* Editorial changes
* Updated terminology to clarify digital signatures are one way to secure VCs and presentations
* Rework key resolution/validation for x5c


-03

*  Include disclosure of age_equal_or_over/18 in the PID example

-02

* Made specific rules for public verification key validation conditional
* Finetuned rules for obtaining public verification key
* Editorial changes
* added Brian Campbell as co-author
* Renamed JWT Issuer Metadata to JWT VC Issuer Metadata
* 'iat' is now optional and allowed to be selectively disclosable
* Fix inconstancy in the .well-known path construction
* Added registration request to IANA for the well-known URI
* Fix some formatting and text in the media type and JWT claim registration requests
* Clarify the optionality of the `cnf` claim
* Added relationships to other documents
* Added PID example

-01

* Introduce rules for type identifiers (Collision-Resistant Name)
* Rename `type` to `vct`
* Removed duplicated and inconsistent requirements on KB-JWT
* Editorial changes
* Added issuer public verification key discovery section.

-00

* Upload as draft-ietf-oauth-sd-jwt-vc-00
* Aligned terminology and descriptions with latest version of SD-JWT

[[ pre Working Group Adoption: ]]

-00

* Initial Version
* Removed W3C VCDM transformation algorithm
* Various editorial changes based on feedback
* Adjusted terminology based on feedback
* Added non-selectively disclosable JWT VC
* Added a note that this is not W3C VCDM
