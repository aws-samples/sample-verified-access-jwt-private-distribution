# Design Document: AVA JWT Key Private Distribution

## Overview

AWS Verified Access (AVA) signs forwarded user claims as ES384 JWTs. To validate signatures, applications must fetch the signing public key by `kid` from `https://public-keys.prod.verified-access.<region>.amazonaws.com/<kid>` — an endpoint reachable only over the public internet. Customers running air-gapped VPCs (no IGW, no NAT) therefore cannot validate JWT signatures.

This design specifies a **controlled network bridge** built from two components: a non-VPC-attached "fetcher" Lambda that runs in the Lambda-managed network (with internet egress) and a consumer-side Interface VPC Endpoint for the Lambda service. Consumer workloads inside an air-gapped VPC invoke the fetcher via `lambda:InvokeFunction` using the VPC endpoint; the call never traverses the public internet from the consumer side, and the fetcher cannot be coerced into fetching anything other than a well-formed AVA public-keys URL.

The framing is deliberate: this is **not a generic egress path**. Every design decision — no function URL, no API Gateway, region derived from the fetcher's own ARN, UUID-shaped `kid` validation, PEM shape validation, resource-policy-gated invoke, VPC endpoint policy scoped to the fetcher ARN — exists to eliminate the ability to abuse this bridge as an SSRF primitive or arbitrary-fetch gadget.

---

# Part 1: High-Level Design (HLD)

## Architecture

```mermaid
graph TB
    subgraph ConsumerAccount["Consumer Account (air-gapped)"]
        subgraph VPC["Air-Gapped VPC (no IGW, no NAT)"]
            Workload["Consumer Workload<br/>(EC2/ECS/Lambda/etc.)"]
            VPCE["Interface VPC Endpoint<br/>com.amazonaws.REGION.lambda<br/>Endpoint Policy: InvokeFunction<br/>scoped to Fetcher ARN"]
            Workload -->|"lambda:InvokeFunction<br/>payload: {kid}"| VPCE
        end
    end

    subgraph ProducerAccount["Producer Account"]
        FetcherPolicy["Resource Policy:<br/>Allow consumer principal(s)<br/>lambda:InvokeFunction"]
        Fetcher["Fetcher Lambda<br/>python3.14, arm64<br/>NOT VPC-attached"]
        FetcherPolicy -.attached.-> Fetcher
    end

    subgraph AWSManaged["Lambda-Managed Network"]
        Fetcher
    end

    subgraph Internet["Public Internet"]
        AVA["public-keys.prod.verified-access<br/>.REGION.amazonaws.com/KID"]
    end

    VPCE -->|"AWS PrivateLink<br/>(never leaves AWS)"| Fetcher
    Fetcher -->|"HTTPS GET<br/>server-constructed URL"| AVA
```

**Key architectural facts:**

- The consumer VPC has no IGW and no NAT. It has exactly one network path out of the VPC for this purpose: the Lambda interface VPC endpoint.
- The Lambda interface VPC endpoint has an endpoint policy restricting `lambda:InvokeFunction` to the fetcher's ARN. Any other Lambda ARN is denied at the endpoint policy layer, even if IAM policies allow it.
- The fetcher Lambda is **not attached to any VPC**. It runs in the Lambda-managed network where AWS provides outbound internet connectivity. It is the *only* component in the system with internet reachability.
- The fetcher has no function URL, no API Gateway, no ALB integration, and no event source mapping. Its only invocation path is `lambda:InvokeFunction`.
- Cross-account trust: the fetcher's resource policy allows specified consumer principals (cross-account IAM). Other principals — including other principals in the producer account — are denied.

## Components

### Component 1: Fetcher Lambda (key-egress tier)

**Purpose:** Fetch AVA signing public keys from the internet-facing AVA endpoint and return PEM-encoded material to authorized callers.

**Responsibilities:**
- Accept a single invoke payload: `{kid: string}`.
- Validate `kid` is UUID-shaped. Reject non-UUID inputs before any network call.
- Derive the region from `context.invoked_function_arn` (the Lambda context object). The caller never supplies a URL, region, hostname, scheme, or path component.
- Construct the upstream URL entirely server-side from the derived region and the validated `kid`.
- Perform an HTTPS GET against the constructed URL with a short timeout.
- Validate the response body parses as an ES384 public key in PEM form. Anything else → error (not returned).
- Return `{pem: string, kid: string, region: string}`.

**Non-responsibilities:**
- Does not cache. Caching lives on the consumer side where the workload owns its lifecycle.
- Does not accept or echo caller-controlled headers, URLs, or network parameters.
- Does not support any other operation. No list, no health check, no diagnostics — the function has one behavior.

### Component 2: Consumer VPC Endpoint

**Purpose:** Give the air-gapped VPC a scoped, policy-constrained channel to invoke exactly one Lambda function.

**Responsibilities:**
- Provision an Interface VPC Endpoint for `com.amazonaws.<region>.lambda` in the air-gapped VPC.
- Apply a VPC endpoint policy that allows `lambda:InvokeFunction` only on the fetcher's ARN.
- Provide a security group allowing HTTPS (443) to the VPCE's ENIs, scoped to the VPC CIDR.

**Non-responsibilities:**
- Does not create an IAM role. The workload's existing execution role must include `lambda:InvokeFunction` on the fetcher ARN. This is the adopter's responsibility.

### Component 3: Reference Consumer Snippet (documentation only)

**Purpose:** Show the integration pattern. This is not deployed infrastructure.

**Responsibilities:**
- Demonstrate JWT `kid` extraction from the header.
- Demonstrate `signer` ARN verification against the expected AVA instance ARN.
- Demonstrate fetcher invocation via boto3 with local cache keyed by `kid`.
- Demonstrate `jwt.decode(..., algorithms=['ES384'])` with the returned PEM.

## Trust Boundaries

```mermaid
graph LR
    subgraph Untrusted["Untrusted"]
        Caller["Consumer Workload<br/>(trusted as invoker,<br/>untrusted as input source)"]
    end

    subgraph TrustBoundary1["Trust Boundary 1:<br/>IAM + Resource Policy + VPCE Policy"]
        Fetcher["Fetcher Lambda"]
    end

    subgraph TrustBoundary2["Trust Boundary 2:<br/>Input Validation"]
        Validator["kid UUID check"]
    end

    subgraph TrustBoundary3["Trust Boundary 3:<br/>Output Validation"]
        PemCheck["PEM / ES384 parse"]
    end

    subgraph Trusted["Trusted (AWS-operated)"]
        AVA["AVA public-keys endpoint"]
    end

    Caller -->|invoke| Fetcher
    Fetcher --> Validator
    Validator -->|UUID only| AVA
    AVA -->|PEM bytes| PemCheck
    PemCheck -->|validated PEM| Caller
```

**Trust boundary 1 (authn/authz at invocation):**
- VPC endpoint policy denies invoke on any ARN except the fetcher.
- Fetcher resource policy denies any principal except the designated consumer principal(s).
- Consumer IAM role allows invoke only on the fetcher ARN.
- All three must authorize for the call to succeed. This is defense in depth.

**Trust boundary 2 (input validation):**
- `kid` must match UUID regex. Anything else is rejected before any network activity.
- No other payload fields are honored. Extra fields are rejected.

**Trust boundary 3 (output validation):**
- Response body must parse as a single PEM-encoded public key.
- Public key must be of type `EC` with curve `SECP384R1` (ES384).
- HTTP status must be 200; 404 is returned to caller as a structured "not found" error, not as a returned PEM.

## Threat Model

The system is explicitly a network bridge from an air-gapped VPC to the public internet. The threat model assumes the VPC air-gap is a real security control — i.e., preventing arbitrary egress matters. The design must not give the caller a way to turn this bridge into generic egress.

### Threats considered

| ID | Threat | Mitigation |
|----|--------|-----------|
| T1 | Caller supplies a URL/hostname to coerce fetch of attacker-controlled endpoint (SSRF) | URL is constructed server-side from the region parsed out of `context.invoked_function_arn` and the `kid`. Caller has no URL, scheme, host, or path input. |
| T2 | Caller supplies a crafted `kid` to inject path components (`../`, `%2f`, `foo/bar`) | `kid` must match strict UUID regex before use. URL construction uses a templated format string with the validated `kid` only. |
| T3 | Caller supplies a crafted `kid` to exploit upstream server behavior (response splitting, overlong URI) | UUID regex bounds length and character set. URI is bounded. |
| T4 | Compromised/malicious producer-account principal invokes the fetcher to use it as generic egress | Fetcher has only one behavior: fetch the AVA URL constructed from `kid`. There is no "arbitrary URL" code path to exploit. Resource policy restricts invoke to designated consumer principals anyway. |
| T5 | Unauthorized principal in consumer account invokes the fetcher | Consumer-account IAM role restricts invoke to designated principals. VPC endpoint policy restricts invoke to the fetcher ARN (reduces blast radius if workload creds leak). |
| T6 | Unauthorized VPC workload uses the VPCE to invoke other Lambda functions | VPC endpoint policy scopes `lambda:InvokeFunction` to the fetcher ARN only. Invocation of any other ARN is denied at the endpoint. |
| T7 | Upstream returns attacker-controlled content (compromised AVA endpoint, DNS spoofing) | TLS to `*.amazonaws.com` with certificate validation. PEM/ES384 shape validation on response. JWT signature verification on consumer side is the ultimate authority. |
| T8 | Fetcher returns a PEM for the wrong `kid` (upstream bug) | Consumer verifies JWT signature with the returned PEM; a wrong key cannot produce a valid signature. Fetcher is not the trust anchor — signature verification is. |
| T9 | Fetcher is used as an amplification/DoS vector against AVA | Fetcher has no retry loop on 5xx. Rate is bounded by consumer invoke rate × Lambda concurrency. Per-invoke work is one GET. |
| T10 | Cached PEM is a stale/rotated-out key | Keys are immutable per `kid` (AVA rotates by issuing a new `kid`). Cache-by-`kid` is always correct. Unknown `kid` → cache miss → fetch. Consumer-side cache is bounded (LRU) to evict old entries as keys rotate. |
| T11 | Fetcher log output leaks PEM contents or kid values to a log aggregator outside the trust boundary | Public keys are not sensitive; logging `kid` is acceptable and useful for audit. Explicitly no secrets involved. |
| T12 | Cross-account invoke is granted to the wrong consumer account by misconfiguration | Sample ships with explicit `ConsumerPrincipalArns` CDK parameter; README documents the threat. |

### Non-threats (explicitly out of scope)

- **Key confidentiality.** The material fetched is a *public* key. Eavesdropping is not a concern beyond the TLS baseline already provided.
- **Eventual consistency of key rotation.** AVA rotates every 7 days by issuing a new `kid`; the old key remains valid for overlap; JWT `exp` is 120s. Consumers that see a new `kid` do a cache miss + fetch within the 120s window.
- **Non-commercial partitions.** GovCloud and China regions use different endpoint naming and different egress postures; they are future work and out of scope here.

### Threats deliberately accepted

- **The fetcher's IAM execution role has internet egress.** This is inherent to the "not VPC-attached" design choice. It is exactly the capability we want in this tier and nowhere else.

## Data Flow

```mermaid
sequenceDiagram
    autonumber
    participant W as Workload (VPC)
    participant V as Lambda VPCE
    participant L as Lambda Service
    participant F as Fetcher Function
    participant A as AVA public-keys

    Note over W: JWT arrives, extract kid
    W->>W: cache_lookup(kid)
    alt cache hit
        W-->>W: return cached PEM
    else cache miss
        W->>V: InvokeFunction(FetcherArn, {kid})
        V->>L: PrivateLink (never leaves AWS)
        L->>L: Check resource policy (principal allowed?)
        L->>L: Check VPCE policy (ARN allowed at endpoint?)
        L->>F: invoke
        F->>F: validate kid is UUID
        F->>F: region = parse_region(context.invoked_function_arn)
        F->>F: url = f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"
        F->>A: HTTPS GET url
        A-->>F: PEM bytes (or 404)
        F->>F: validate response is ES384 PEM
        F-->>L: {pem, kid, region}
        L-->>V: response
        V-->>W: response
        W->>W: cache_put(kid, PEM)
    end
    W->>W: jwt.decode(token, PEM, algorithms=['ES384'])
```

## Deployment Topology

Two CDK stacks, deployed as independent units:

**FetcherStack** (producer account, region R):
- `aws_lambda.Function` — the fetcher, python3.14, arm64, no VPC config
- `aws_lambda.CfnPermission` (or resource policy) — allow `ConsumerPrincipalArns` to invoke
- `aws_logs.LogGroup` — for the fetcher
- CloudFormation output: `FetcherFunctionArn`

**ConsumerStack** (consumer account, same region R):
- `aws_ec2.InterfaceVpcEndpoint` for `ec2.InterfaceVpcEndpointAwsService.LAMBDA`
  - `policyDocument` restricting `lambda:InvokeFunction` to `FetcherFunctionArn`
- `aws_ec2.SecurityGroup` allowing HTTPS from VPC CIDR to VPCE ENIs
- Input parameters: `FetcherFunctionArn`, `vpc_id`, `vpc_cidr`, `subnet_ids`
- Does NOT create an IAM role — the adopter's workload role must include `lambda:InvokeFunction` on the fetcher ARN

Multi-region customers deploy both stacks once per region. This matches the fact that AVA keys are regional and Lambda is regional.

## Correctness Properties (Summary, HLD level)

These are elaborated as PBT-targetable properties in the LLD.

| # | Property | Type |
|---|----------|------|
| P1 | Input validation: only UUID-shaped `kid` accepted | PBT |
| P2 | URL integrity: upstream URL is a pure function of `(region_from_arn, validated_kid)` | PBT |
| P3 | Response validation: output is an ES384 public key in PEM form, else error | PBT |
| P4 | No arbitrary-fetch primitive: ∀ valid payloads, URL matches `^https://public-keys\.prod\.verified-access\.[a-z0-9-]+\.amazonaws\.com/{uuid}$` | PBT |
| P5 | Idempotence: same `(region, kid)` → same PEM (modulo upstream absence) | PBT |
| P6 | Least-privilege invoke: only allowlisted consumer principals can invoke | Policy test (cfn-guard / manual) |
| P7 | Rotation boundary: new `kid` resolvable within 120s | Latency SLO (load test, not PBT) |

## Non-Goals

- No reference consumer Lambda. Snippet only.
- No JWKS sync pattern (S3-based alternative considered and rejected for this iteration).
- No support for GovCloud, China, or other non-commercial AWS partitions.
- Not a replacement for a native private-endpoint offering from AWS Verified Access. If and when the service publishes the public-keys endpoint as a VPC endpoint, this sample becomes unnecessary.

---

# Part 2: Low-Level Design (LLD)

## Core Interfaces and Types

### Invoke payload and response

```python
# Fetcher invoke payload (what the consumer sends)
InvokePayload = TypedDict("InvokePayload", {
    "kid": str,  # UUID-shaped; no other fields honored
})

# Fetcher success response
FetcherResponse = TypedDict("FetcherResponse", {
    "pem": str,        # PEM-encoded ES384 public key
    "kid": str,        # echoed for client-side assertion
    "region": str,     # server-derived from context.invoked_function_arn
})

# Fetcher error response (Lambda returns this as a handled error, not an exception)
FetcherError = TypedDict("FetcherError", {
    "error": str,      # error code from ErrorCode enum
    "message": str,    # human-readable detail, no caller input echoed back
})
```

### Error taxonomy

```python
from enum import Enum

class ErrorCode(str, Enum):
    INVALID_KID         = "InvalidKid"          # kid missing or not UUID-shaped
    EXTRA_FIELDS        = "ExtraFields"         # payload contained keys other than 'kid'
    UPSTREAM_NOT_FOUND  = "UpstreamNotFound"    # AVA returned 404 for this kid
    UPSTREAM_ERROR      = "UpstreamError"       # AVA returned non-2xx, non-404
    UPSTREAM_TIMEOUT    = "UpstreamTimeout"     # network timeout fetching from AVA
    INVALID_PEM         = "InvalidPem"          # response did not parse as PEM
    INVALID_KEY_TYPE    = "InvalidKeyType"      # PEM parsed but not ES384 (EC secp384r1)
```

Error messages never include raw caller input. Logs may include `kid` (non-sensitive).

## Key Functions with Formal Specifications

### `handler(event, context)` — Lambda entry point

```python
def handler(event: dict, context) -> dict:
    """
    AWS Lambda entry point. Validates input, fetches PEM from AVA, validates output.
    """
```

**Preconditions:**
- `event` is a dict (Lambda invocation envelope).
- `context.invoked_function_arn` is present on the Lambda context object and matches the standard Lambda ARN shape `arn:aws:lambda:<region>:<account>:function:<name>`.

**Postconditions:**
- Returns a `FetcherResponse` dict if and only if:
  1. `event` contains exactly one key: `kid`, and
  2. `event["kid"]` matches UUID regex `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$` (lowercase), and
  3. Upstream GET against `f"https://public-keys.prod.verified-access.{region_from_arn}.amazonaws.com/{kid}"` returns 200, and
  4. Response body parses as a PEM-encoded EC public key on curve SECP384R1.
- Otherwise returns a `FetcherError` dict with the appropriate `ErrorCode`.
- No case raises an unhandled exception. All failure modes are structured errors.
- No caller-supplied string appears in any outbound network primitive other than substituted as the `{kid}` positional segment of the URL, and only after passing the UUID regex.

**Loop invariants:** None (no loops in the handler).

### `validate_payload(event)` — Payload validator

```python
def validate_payload(event: dict) -> str:
    """
    Validates the invoke payload and returns the kid.
    Raises InputValidationError with an ErrorCode on any violation.
    """
```

**Preconditions:**
- `event` is a dict.

**Postconditions:**
- Returns a string that matches `KID_REGEX`, if and only if:
  - `event` has exactly one key, and
  - That key is `"kid"`, and
  - The value is a string matching `KID_REGEX`.
- Otherwise raises `InputValidationError` with `ErrorCode.INVALID_KID` or `ErrorCode.EXTRA_FIELDS`.
- Does not mutate `event`.
- Does not perform network I/O.

**Loop invariants:** None.

### `parse_region_from_arn(function_arn)` — Region extractor

```python
def parse_region_from_arn(function_arn: str) -> str:
    """
    Extracts the region segment from a Lambda function ARN.
    Raises InvalidArnError if the ARN is malformed.
    """
```

**Preconditions:**
- `function_arn` is the string from `context.invoked_function_arn`.

**Postconditions:**
- Returns the region segment (position 3 of the ARN, 0-indexed) if and only if:
  1. `function_arn` splits on `:` into exactly 7 parts, and
  2. Parts 0, 1, 2 are `"arn"`, `"aws"`, `"lambda"` respectively, and
  3. Part 3 (the region) matches `REGION_REGEX`.
- Otherwise raises `InvalidArnError`. This is an internal error — it indicates AWS gave us a malformed ARN, which should be impossible.
- Does not perform network I/O.

**Loop invariants:** None.

### `build_url(region, kid)` — URL constructor

```python
def build_url(region: str, kid: str) -> str:
    """
    Constructs the AVA public-keys URL.
    """
```

**Preconditions:**
- `region` matches `^[a-z]{2}-[a-z]+-\d+$` (basic commercial region shape).
- `kid` matches `KID_REGEX`.

**Postconditions:**
- Returns exactly `f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"`.
- No other transformation. No URL encoding needed (inputs are pre-validated to be URL-safe).
- The returned string matches `AVA_URL_REGEX` (see Correctness Properties).

**Loop invariants:** None.

### `fetch_pem(url, timeout_s)` — Network fetcher

```python
def fetch_pem(url: str, timeout_s: float = 3.0) -> bytes:
    """
    Performs HTTPS GET and returns the response body.
    Raises UpstreamError / UpstreamNotFound / UpstreamTimeout.
    """
```

**Preconditions:**
- `url` matches `AVA_URL_REGEX`.
- `timeout_s` is positive and ≤ 10.

**Postconditions:**
- Returns response body bytes if status == 200.
- Raises `UpstreamNotFoundError` if status == 404.
- Raises `UpstreamError` if any other non-2xx status.
- Raises `UpstreamTimeoutError` on socket timeout.
- Does not follow redirects (the AVA endpoint does not redirect; following redirects would weaken T1/T4 mitigation).
- Sends no caller-controllable headers. `User-Agent` is a fixed string.

**Loop invariants:** None (the fetcher uses `urllib.request` from the stdlib and does not implement a retry loop — see T9).

### `validate_pem(pem_bytes)` — Response validator

```python
def validate_pem(pem_bytes: bytes) -> str:
    """
    Verifies the response is a single PEM-encoded ES384 public key using the
    Python standard library only. Returns the PEM as a string.
    Raises InvalidPemError or InvalidKeyTypeError.
    """
```

**Rationale for stdlib-only approach:** The Fetcher has no third-party runtime dependencies (Requirement R13). Pulling in `cryptography` would require a Docker-bundled Lambda asset or a pinned pre-built wheel; neither is needed for shape+OID validation. The consumer-side JWT signature verification (`jwt.decode(..., algorithms=['ES384'])`) remains the trust anchor (threat T8), so this validator only needs to reject responses that are clearly not ES384 PEMs.

**Preconditions:**
- `pem_bytes` is bytes.

**Postconditions:**
- Returns a decoded string if and only if:
  1. `pem_bytes` decodes as UTF-8, and
  2. The decoded string matches the PEM envelope `^-----BEGIN PUBLIC KEY-----\n(<base64>\n)+-----END PUBLIC KEY-----\n?$`, and
  3. The base64 body decodes to bytes that form a valid DER `SubjectPublicKeyInfo` structure, and
  4. The `algorithm` field of the `SubjectPublicKeyInfo` contains the OID for `id-ecPublicKey` (`1.2.840.10045.2.1`) with a parameter OID equal to `secp384r1` (`1.3.132.0.34`).
- Raises `InvalidPemError` when conditions 1, 2, or 3 fail.
- Raises `InvalidKeyTypeError` when condition 4 fails (shape is a valid SPKI but the algorithm/curve is not ES384).
- Does not perform network I/O.
- Does not import any third-party module.

**DER walk:** A minimal DER walker in `src/fetcher/der.py` consumes enough of the `SubjectPublicKeyInfo` structure to assert the two OIDs. It does not validate the actual public-key bit string (uncompressed point, curve membership, etc.) — that is the consumer's verification step's job. The walker handles the small subset of ASN.1 DER needed: `SEQUENCE`, `OBJECT IDENTIFIER`, and `BIT STRING` tag/length headers.

**Loop invariants:** The DER walker iterates over at most 4 TLV-encoded elements (outer SEQUENCE, AlgorithmIdentifier SEQUENCE, two OBJECT IDENTIFIERs). No unbounded recursion.

## Algorithmic Pseudocode

### Main handler algorithm

```pascal
ALGORITHM handler(event)
INPUT: event of type dict
OUTPUT: response of type FetcherResponse | FetcherError

BEGIN
  // Step 1: Validate payload (no network I/O yet)
  TRY
    kid ← validate_payload(event)
  CATCH InputValidationError AS e
    log(level=WARN, code=e.code, msg="input validation rejected")
    RETURN {error: e.code, message: sanitized_message(e.code)}
  END TRY

  ASSERT kid matches KID_REGEX

  // Step 2: Resolve region from the Lambda context (server-derived; never caller-supplied)
  // context.invoked_function_arn is provided by the Lambda runtime; parsing it
  // ties region to function identity (cannot be spoofed by env manipulation).
  region ← parse_region_from_arn(context.invoked_function_arn)
  ASSERT region matches REGION_REGEX

  // Step 3: Construct URL (pure function of validated inputs + env)
  url ← build_url(region, kid)
  ASSERT url matches AVA_URL_REGEX

  // Step 4: Fetch
  TRY
    pem_bytes ← fetch_pem(url, timeout_s=3.0)
  CATCH UpstreamNotFoundError
    log(level=INFO, kid=kid, msg="upstream 404")
    RETURN {error: UPSTREAM_NOT_FOUND, message: "key not found for kid"}
  CATCH UpstreamTimeoutError
    log(level=WARN, kid=kid, msg="upstream timeout")
    RETURN {error: UPSTREAM_TIMEOUT, message: "upstream timeout"}
  CATCH UpstreamError AS e
    log(level=WARN, kid=kid, status=e.status, msg="upstream error")
    RETURN {error: UPSTREAM_ERROR, message: "upstream error"}
  END TRY

  // Step 5: Validate response shape
  TRY
    pem_str ← validate_pem(pem_bytes)
  CATCH InvalidPemError
    log(level=ERROR, kid=kid, msg="invalid PEM from upstream")
    RETURN {error: INVALID_PEM, message: "upstream response not PEM"}
  CATCH InvalidKeyTypeError
    log(level=ERROR, kid=kid, msg="non-ES384 key from upstream")
    RETURN {error: INVALID_KEY_TYPE, message: "upstream key not ES384"}
  END TRY

  // Step 6: Return
  log(level=INFO, kid=kid, msg="success")
  RETURN {pem: pem_str, kid: kid, region: region}
END
```

**Preconditions:**
- Lambda runtime provides a context object with `invoked_function_arn`.
- Caller has passed IAM, resource policy, and VPCE policy checks (otherwise we are not invoked).

**Postconditions:**
- Returns `FetcherResponse` on success; structured `FetcherError` on every other path.
- No uncaught exception escapes the handler.
- No caller string influences network I/O outside the validated `kid`.

### Payload validation algorithm

```pascal
ALGORITHM validate_payload(event)
INPUT: event of type dict
OUTPUT: kid of type string
RAISES: InputValidationError

BEGIN
  IF NOT isinstance(event, dict) THEN
    RAISE InputValidationError(INVALID_KID, "payload must be an object")
  END IF

  // Exactly one key, exactly the key "kid"
  keys ← set(event.keys())
  IF keys ≠ {"kid"} THEN
    IF "kid" NOT IN keys THEN
      RAISE InputValidationError(INVALID_KID, "kid missing")
    ELSE
      RAISE InputValidationError(EXTRA_FIELDS, "payload must contain only kid")
    END IF
  END IF

  kid ← event["kid"]
  IF NOT isinstance(kid, str) THEN
    RAISE InputValidationError(INVALID_KID, "kid must be string")
  END IF

  IF NOT KID_REGEX.fullmatch(kid) THEN
    RAISE InputValidationError(INVALID_KID, "kid not UUID-shaped")
  END IF

  RETURN kid
END
```

**Preconditions:** `event` is received from Lambda invoke envelope.

**Postconditions:** Returns a string that matches `KID_REGEX` exactly, or raises. No partial/normalized/coerced inputs returned.

## Regex Constants

```python
KID_REGEX     = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
REGION_REGEX  = r"^[a-z]{2}-[a-z]+-\d+$"
AVA_URL_REGEX = r"^https://public-keys\.prod\.verified-access\.[a-z]{2}-[a-z]+-\d+\.amazonaws\.com/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
```

Notes:
- Lowercase-only `kid`. AWS documents `kid` as lowercase UUID; rejecting uppercase is a deliberate narrowing.
- UUID variant/version bits are not constrained. AVA does not document which UUID variant it uses, and the upstream URL would accept any 8-4-4-4-12 hex regardless. We validate shape, not semantic UUID validity.

## IAM and Resource Policies

### Fetcher resource policy (producer account)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowConsumerInvoke",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::<CONSUMER_ACCOUNT_ID>:role/<CONSUMER_WORKLOAD_ROLE_NAME>"
        ]
      },
      "Action": "lambda:InvokeFunction",
      "Resource": "arn:aws:lambda:<REGION>:<PRODUCER_ACCOUNT_ID>:function:<FETCHER_NAME>"
    }
  ]
}
```

Emitted via `aws_lambda.CfnPermission` per principal in the CDK stack. The CDK stack exposes a `consumer_principal_arns: list[str]` construct parameter.

### Fetcher execution role (producer account)

Minimal: only `AWSLambdaBasicExecutionRole` managed policy for CloudWatch Logs. No VPC actions, no S3, no Secrets Manager. The fetcher has no AWS API dependencies — the AVA endpoint is internet HTTPS, not a SigV4 API.

### Consumer workload IAM policy (consumer account — adopter's responsibility)

The ConsumerStack does not create an IAM role. The adopter's existing workload execution role must include this policy statement:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "InvokeFetcher",
      "Effect": "Allow",
      "Action": "lambda:InvokeFunction",
      "Resource": "arn:aws:lambda:<REGION>:<PRODUCER_ACCOUNT_ID>:function:<FETCHER_NAME>"
    }
  ]
}
```

### VPC endpoint policy (consumer account)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowFetcherInvokeOnly",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "lambda:InvokeFunction",
      "Resource": "arn:aws:lambda:<REGION>:<PRODUCER_ACCOUNT_ID>:function:<FETCHER_NAME>"
    }
  ]
}
```

The endpoint policy is scoped to `lambda:InvokeFunction` on the fetcher ARN. Any other Lambda API call, or InvokeFunction on any other ARN, is denied at the endpoint — even if principal IAM would otherwise allow it. This is the load-bearing control for threat T6.

## Correctness Properties (PBT formulation)

Property-based tests use `hypothesis` (Python idiomatic choice).

### P1. Input validation rejects non-UUID kids

```
∀ s: str where s does NOT match KID_REGEX
  validate_payload({"kid": s}) raises InputValidationError(INVALID_KID)

∀ d: dict where keys(d) ≠ {"kid"}
  validate_payload(d) raises InputValidationError(INVALID_KID or EXTRA_FIELDS)
```

Hypothesis strategy: `text()` filtered to not match `KID_REGEX`; dicts with random extra keys.

### P2. URL is a pure function of (region, kid)

```
∀ r: str matching REGION_REGEX,
∀ k: str matching KID_REGEX:
  build_url(r, k) == f"https://public-keys.prod.verified-access.{r}.amazonaws.com/{k}"
  ∧ build_url(r, k) == build_url(r, k)   // determinism, no hidden state
```

### P3. Response validation rejects non-ES384-PEM

```
∀ b: bytes where b does not decode to a valid SECP384R1 PEM public key:
  validate_pem(b) raises InvalidPemError or InvalidKeyTypeError

∀ b: bytes that is a valid SECP384R1 PEM public key:
  validate_pem(b) returns the PEM as a string
```

Hypothesis strategies:
- Negative: `binary()`, PEM-shaped bytes with wrong curve (SECP256R1, SECP521R1), PEM-shaped RSA keys, truncated PEMs, PEMs with the correct envelope but corrupted DER bodies.
- Positive: PEMs generated on-the-fly by `cryptography.hazmat` with SECP384R1 (test-only dependency; the runtime validator does not import `cryptography`).

### P4. No arbitrary-fetch primitive (most important property)

```
∀ payload: dict:
  LET outbound_url = the URL fetch_pem would be called with during handler(payload)
  THEN either:
    (a) handler returns an error before any network call (validation rejected), OR
    (b) outbound_url matches AVA_URL_REGEX
  In no case does outbound_url contain any substring from payload other than a kid that matches KID_REGEX,
  and no case does outbound_url reach any host other than public-keys.prod.verified-access.*.amazonaws.com
```

Test implementation: `hypothesis` strategy generates arbitrary dicts (including adversarial values — strings with `/`, `..`, `?`, `#`, `@`, whitespace, null bytes, CRLF, unicode confusables, absurdly long). The test mocks `fetch_pem` to a spy that captures the URL argument. For every generated payload, the spy is either never called (validation rejected) or called with a URL that passes `AVA_URL_REGEX.fullmatch`. No other outcome is acceptable.

### P5. Idempotence

```
∀ r: str matching REGION_REGEX,
∀ k: str matching KID_REGEX,
  GIVEN upstream returns the same bytes for url=build_url(r, k):
    handler({"kid": k}) invoked with a function ARN whose region segment == r
    returns identical response on repeated invocation
```

Test implementation: deterministic mock of `fetch_pem`. Assert repeated invocations produce byte-identical responses.

### P6. Least-privilege invoke (policy test, not PBT)

Tests that the synthesized CloudFormation:
- Fetcher resource policy `Principal.AWS` ⊆ `consumer_principal_arns` construct parameter.
- Fetcher resource policy `Resource` == fetcher ARN.
- Consumer IAM role `Resource` == fetcher ARN.
- VPC endpoint policy `Resource` == fetcher ARN.

Implemented with `aws_cdk.assertions.Template` matchers.

### P7. Rotation boundary (latency SLO, not PBT)

Measured in a load test (not shipped as unit test). Budget:
- Lambda cold start (arm64, python3.14): ≤ 1000 ms p99
- HTTPS GET to AVA: ≤ 500 ms p99
- PEM parse + return: ≤ 50 ms p99
- VPCE + network round-trip: ≤ 200 ms p99
- **Total cold-path p99: ≤ 1.75 s, well within 120 s JWT `exp` window.**

## Example Usage

### Reference consumer snippet (documentation only)

```python
# consumer_snippet.py — NOT deployed, shown in README as reference.
# Runs inside the air-gapped VPC on EC2/ECS/Lambda/etc.
import json
import os
from collections import OrderedDict
import boto3
import jwt

FETCHER_ARN     = os.environ["AVA_FETCHER_ARN"]
EXPECTED_SIGNER = os.environ["AVA_INSTANCE_ARN"]  # required per AWS docs

_lambda = boto3.client("lambda")

# Process-local LRU cache: kid -> PEM string.
# Bounded to prevent unbounded growth as AVA rotates signing keys.
# Override via AVA_PEM_CACHE_SIZE environment variable if needed.
_MAX_CACHE_SIZE = int(os.environ.get("AVA_PEM_CACHE_SIZE", "10"))
_cache: OrderedDict[str, str] = OrderedDict()

def _resolve_pem(kid: str) -> str:
    cached = _cache.get(kid)
    if cached is not None:
        _cache.move_to_end(kid)
        return cached
    resp = _lambda.invoke(
        FunctionName=FETCHER_ARN,
        InvocationType="RequestResponse",
        Payload=json.dumps({"kid": kid}).encode(),
    )
    body = json.loads(resp["Payload"].read())
    if "error" in body:
        raise RuntimeError(f"fetcher error: {body['error']}")
    pem = body["pem"]
    _cache[kid] = pem
    if len(_cache) > _MAX_CACHE_SIZE:
        _cache.popitem(last=False)
    return pem

def verify_ava_jwt(token: str) -> dict:
    # 1. Extract kid from header without verifying signature yet.
    header = jwt.get_unverified_header(token)
    kid = header["kid"]

    # 2. Resolve PEM via fetcher (with cache).
    pem = _resolve_pem(kid)

    # 3. Verify signer and signature. jwt.decode enforces exp by default.
    claims = jwt.decode(
        token,
        pem,
        algorithms=["ES384"],
        options={"require": ["exp", "iss"]},
    )

    # 4. Required per AWS docs: verify signer ARN matches expected AVA instance.
    if claims.get("signer") != EXPECTED_SIGNER:
        raise jwt.InvalidIssuerError("signer ARN mismatch")

    return claims
```

## Error Handling

| Failure mode | Handler response | Caller-side action |
|--------------|-----------------|-------------------|
| Invalid `kid` | `{error: "InvalidKid"}` | Do not retry. Caller has a bug. |
| Extra payload fields | `{error: "ExtraFields"}` | Do not retry. Caller has a bug. |
| AVA 404 | `{error: "UpstreamNotFound"}` | Do not retry. Either `kid` is stale (caller should re-read JWT header) or was never valid. |
| AVA timeout | `{error: "UpstreamTimeout"}` | Retry with exponential backoff, max 2 retries. |
| AVA 5xx | `{error: "UpstreamError"}` | Retry with exponential backoff, max 2 retries. |
| Response not PEM | `{error: "InvalidPem"}` | Alarm-worthy. Do not retry. AVA is misbehaving. |
| Response not ES384 | `{error: "InvalidKeyType"}` | Alarm-worthy. Do not retry. AVA is misbehaving. |
| IAM/ResourcePolicy/VPCE deny | Lambda invoke fails at AWS control plane | Caller gets `AccessDeniedException`. Fix config. |

## Testing Strategy

### Unit tests

- `validate_payload`: positive and negative tables
- `build_url`: golden values
- `validate_pem`: positive (generated ES384 PEMs — via `cryptography` dev-only) and negative (wrong-curve PEMs, RSA PEMs, garbage, corrupted DER bodies)

### Property-based tests (`hypothesis`)

- P1, P2, P3, P4, P5 per formulations above.

### Integration tests

- Deploy FetcherStack to a sandbox account.
- Invoke with a valid kid from an existing AVA instance; assert success response.
- Invoke with a never-seen kid; assert `UpstreamNotFound`.
- Invoke with malformed payloads; assert `InvalidKid` / `ExtraFields`.

### Policy tests (CDK assertions)

- P6 per formulation above, using `aws_cdk.assertions.Template`.

### Load test (for P7 SLO)

- Invoke with 1000 unique kids from cold start state; measure p50/p99 latency. Report against budget.

## Dependencies

### Runtime (fetcher Lambda)

- `python3.14` (AWS Lambda managed runtime, arm64)
- **Standard library only.** No third-party runtime dependencies. PEM/SPKI/DER inspection is implemented in `src/fetcher/der.py` using `base64` and `re` from the stdlib. Network I/O uses `urllib.request` from the stdlib.

### Build/dev

- `uv` (Python project and venv manager; used for dependency management via native commands: `uv add`, `uv remove`, `uv sync`, `uv run`)
- `aws-cdk-lib` (Python)
- `constructs`
- `hypothesis` (PBT)
- `pytest`, `pytest-cov`
- `cryptography` (dev-only; used in tests to **generate** SECP384R1/SECP256R1/RSA PEM fixtures for P3's positive and negative strategies; never imported by the Lambda handler)
- `pyjwt` (for integration-test JWT fixtures and the reference consumer snippet)

### Consumer-side (reference snippet only)

- `boto3`
- `pyjwt`

## Open Questions (deferred, not blocking)

- Should the sample include a Terraform translation in a sibling directory, or leave that to downstream? (Spec says "translated later"; sample ships CDK only.)
- JWKS sync alternative pattern — out of scope for this iteration but candidate for a follow-up spec.

## References

- AWS Verified Access — User claims passing and signature verification: https://docs.aws.amazon.com/verified-access/latest/ug/user-claims-passing.html
- AWS Lambda runtimes (Python 3.14 on Amazon Linux 2023, arm64): https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
- Interface VPC endpoints for Lambda: https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc-endpoints.html
- AWS PrivateLink for Lambda: https://docs.aws.amazon.com/vpc/latest/privatelink/
