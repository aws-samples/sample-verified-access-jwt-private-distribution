# Implementation Plan: AVA JWT Key Private Distribution

## Overview

This plan builds the feature in the order that protects the most important correctness property (P4: no arbitrary-fetch primitive) first. Property-based tests for the handler's input/URL/output contracts are written alongside the handler code so that each property is enforced from the first commit. The CDK stacks are built on top of a handler that already passes its PBT suite. Policy-level tests assert the least-privilege invariants on the synthesized CloudFormation.

Ordering rationale:
- **Repo scaffolding first** so every subsequent task has a consistent place to live.
- **Fetcher handler + PBT next**, because the handler is the trust-critical code. Its correctness properties (P1–P5) must hold independently of any CDK wiring.
- **Fetcher CDK stack after the handler**, because the stack packages the handler. Resource-policy tests (part of P6) attach here.
- **Consumer CDK stack after the fetcher stack**, because its inputs depend on the fetcher's outputs (ARN).
- **README and load-test procedure last**, once all the behaviors they describe are real.

Tasks marked with `*` after the checkbox are optional and can be skipped for a minimal MVP. Core implementation and the PBT suite for P1–P5 are never optional.

## Tasks

- [ ] 1. Scaffold the CDK Python repository using uv
  - [x] 1.1 Initialize repo layout and uv project
    - Create directories: `src/fetcher/`, `infra/fetcher_stack/`, `infra/consumer_stack/`, `tests/unit/`, `tests/pbt/`, `tests/policy/`, `tests/integration/`, `tests/load/`
    - Create `__init__.py` files in each Python package directory
    - Initialize the uv project at repo root with `uv init --python 3.14`
    - Add dev dependencies using **native uv commands** (`uv add` / `uv add --dev`, NOT `uv pip install`):
      - `uv add --dev hypothesis pytest pytest-cov`
      - `uv add --dev aws-cdk-lib constructs`
      - `uv add --dev cryptography` (dev-only — used by tests to generate PEM fixtures; the Lambda handler does NOT import `cryptography`)
      - `uv add --dev boto3 pyjwt` (for integration test fixtures and reference snippet)
    - Commit `pyproject.toml` and `uv.lock` to the repo so consumers get deterministic dev environments via `uv sync`
    - Create `.gitignore` covering Python (`__pycache__`, `*.pyc`, `.pytest_cache`, `.coverage`, `dist/`, `build/`, `*.egg-info/`, `.venv/`) and CDK (`cdk.out/`, `.cdk.staging/`)
    - Create empty `LICENSE` placeholder (license is chosen by the publication process downstream; leave as a placeholder)
    - **Rationale**: `uv` is the local dev manager. Native uv commands produce a first-class `pyproject.toml` + `uv.lock`; `uv pip install` would bypass the project model and break reproducibility. The fetcher deployment package is stdlib-only (see task 4.1), so runtime dependencies never enter this list.
    - _Requirements: R13.3, R13.4, R15.1_

  - [x] 1.2 Create CDK app entry point
    - Create `app.py` at repo root that instantiates `FetcherStack` and `ConsumerStack` behind CDK context-driven parameters (consumer principal ARNs, existing VPC id, subnet ids, fetcher ARN for the consumer side)
    - Add `cdk.json` with `"app": "uv run python app.py"` (invoking the app through `uv run` ensures the venv is used without manual activation) and sensible feature flags
    - _Requirements: R15.1, R2.1, R2.2, R2.3_

- [ ] 2. Implement the fetcher handler with property-based tests in lockstep
  - [x] 2.1 Add handler module skeleton and regex constants
    - Create `src/fetcher/handler.py`
    - Define `KID_REGEX`, `REGION_REGEX`, `AVA_URL_REGEX` as compiled `re.Pattern` objects (anchored with `^...$`)
    - Define `ErrorCode` enum with exactly these members: `INVALID_KID`, `EXTRA_FIELDS`, `UPSTREAM_NOT_FOUND`, `UPSTREAM_ERROR`, `UPSTREAM_TIMEOUT`, `INVALID_PEM`, `INVALID_KEY_TYPE`
    - Define internal exceptions: `InputValidationError`, `InvalidArnError`, `UpstreamError`, `UpstreamNotFoundError`, `UpstreamTimeoutError`, `InvalidPemError`, `InvalidKeyTypeError`
    - _Requirements: R10.1, R10.2_

  - [x] 2.2 Implement `validate_payload`
    - Function signature: `validate_payload(event: dict) -> str`
    - Reject non-dict inputs, missing `kid`, extra keys, non-string `kid`, and `kid` values not matching `KID_REGEX`
    - Distinguish `INVALID_KID` (missing/non-string/wrong-shape) from `EXTRA_FIELDS` (unexpected keys) per the algorithmic pseudocode in design §"Payload validation algorithm"
    - Perform no network I/O; do not mutate `event`
    - _Requirements: R5.1, R5.2, R5.3, R5.4, R5.5, R5.6, R5.7_

  - [x] 2.3 Write property test P1 — input validation rejects non-UUID kids
    - Create `tests/pbt/test_p1_input_validation.py`
    - Module docstring identifies the property: **P1 — Input validation: only UUID-shaped `kid` accepted**
    - **Property 1: Input validation rejects non-UUID kids**
    - **Validates: Requirements R5.2, R5.7**
    - Hypothesis strategy 1: `text()` filtered to not match `KID_REGEX` → assert `validate_payload({"kid": s})` raises `InputValidationError` with `ErrorCode.INVALID_KID`
    - Hypothesis strategy 2: dicts whose key set is not exactly `{"kid"}` (missing, extra, both) → assert the appropriate `INVALID_KID` or `EXTRA_FIELDS` error
    - Include explicit corner cases via `@example`: empty string, strings with `/`, `..`, `?`, `#`, `@`, whitespace, CR/LF, null byte, overlong strings, uppercase hex (must be rejected — design narrows to lowercase)
    - _Requirements: R5.2, R5.4, R5.5, R5.6, R5.7_

  - [x] 2.4 Implement `parse_region_from_arn`
    - Function signature: `parse_region_from_arn(function_arn: str) -> str`
    - Split on `:` and validate exactly 7 parts with `arn:aws:lambda` prefix; region part must match `REGION_REGEX`
    - Raise `InvalidArnError` on malformed ARN (internal error — ARN comes from Lambda runtime)
    - _Requirements: R6.1, R6.4_

  - [x] 2.5 Write unit tests for `parse_region_from_arn`
    - Create `tests/unit/test_parse_region_from_arn.py`
    - Positive cases for several commercial regions (`us-east-1`, `eu-west-2`, `ap-southeast-3`, `sa-east-1`)
    - Negative cases: wrong partition (`aws-us-gov`, `aws-cn`), wrong service, missing segments, extra segments, region segment not matching regional pattern, empty string
    - _Requirements: R6.1, R6.4, R15.2_

  - [x] 2.6 Implement `build_url`
    - Function signature: `build_url(region: str, kid: str) -> str`
    - Return `f"https://public-keys.prod.verified-access.{region}.amazonaws.com/{kid}"`
    - No URL encoding, no additional transformation — inputs are pre-validated to be URL-safe by `KID_REGEX` and `REGION_REGEX`
    - _Requirements: R7.1_

  - [x] 2.7 Write unit tests for `build_url`
    - Create `tests/unit/test_build_url.py`
    - Golden-value assertions across several regions and representative UUIDs
    - _Requirements: R7.1_

  - [x] 2.8 Write property test P2 — URL is a pure function of (region, kid)
    - Create `tests/pbt/test_p2_url_purity.py`
    - Module docstring identifies the property: **P2 — URL integrity: upstream URL is a pure function of `(region_from_arn, validated_kid)`**
    - **Property 2: URL is a pure function of (region, kid)**
    - **Validates: Requirements R7.1**
    - Hypothesis strategies: regions drawn from `REGION_REGEX` shape; kids drawn from `KID_REGEX` shape
    - Assert `build_url(r, k) == f"https://public-keys.prod.verified-access.{r}.amazonaws.com/{k}"`
    - Assert determinism: `build_url(r, k) == build_url(r, k)` across two independent calls (no hidden state)
    - Assert the constructed URL matches `AVA_URL_REGEX`
    - _Requirements: R7.1, R7.2_

  - [x] 2.9 Implement `fetch_pem`
    - Function signature: `fetch_pem(url: str, timeout_s: float = 3.0) -> bytes`
    - Use `urllib.request` from the standard library (no `requests` dependency — avoids pulling a transitive graph into the Lambda deployment)
    - Pre-assert `url` matches `AVA_URL_REGEX` (defense in depth even though caller validates)
    - Build request with a fixed `User-Agent` header; do not accept any caller-supplied headers
    - Configure the opener to NOT follow redirects (custom `HTTPRedirectHandler` that raises)
    - On HTTP 200 return response body bytes; on 404 raise `UpstreamNotFoundError`; on other non-2xx raise `UpstreamError` (carry status code); on `socket.timeout`/`urllib.error.URLError` with timeout raise `UpstreamTimeoutError`
    - Apply `timeout_s` to the request (default 3.0, cap at 10.0)
    - _Requirements: R7.2, R7.3, R7.4, R7.5, R8.2, R8.3, R8.4_

  - [x] 2.10 Write unit tests for `fetch_pem`
    - Create `tests/unit/test_fetch_pem.py`
    - Use `unittest.mock` to patch `urllib.request.urlopen`; verify 200/404/5xx/timeout mapping to exception types
    - Verify a mocked 3xx redirect response is NOT followed and surfaces as an error
    - Verify the outgoing request carries a fixed User-Agent and no caller headers (the function has no caller-header parameter, but assert the header set on the request object)
    - _Requirements: R7.3, R7.4, R7.5, R8.2, R8.3, R8.4_

  - [x] 2.11 Implement stdlib-only `validate_pem` and supporting DER walker
    - Create `src/fetcher/der.py` — minimal DER tag/length/value walker using stdlib only. Must handle exactly these ASN.1 tags: `SEQUENCE` (0x30), `OBJECT IDENTIFIER` (0x06), `BIT STRING` (0x03). Reject indefinite-length form (unused by `SubjectPublicKeyInfo`).
    - OID constants: `OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"` (id-ecPublicKey), `OID_SECP384R1 = "1.3.132.0.34"` (secp384r1).
    - Create `validate_pem(pem_bytes: bytes) -> str` in `src/fetcher/handler.py`:
      - Decode `pem_bytes` as UTF-8; on `UnicodeDecodeError` raise `InvalidPemError`.
      - Match the PEM envelope with a compiled anchored regex: `^-----BEGIN PUBLIC KEY-----\n(<base64>\n)+-----END PUBLIC KEY-----\n?$`. On mismatch raise `InvalidPemError`.
      - Base64-decode the body. On `binascii.Error` raise `InvalidPemError`.
      - Walk the DER: outer `SEQUENCE` → inner `AlgorithmIdentifier SEQUENCE` → two `OBJECT IDENTIFIER`s. On any malformed/truncated TLV raise `InvalidPemError`.
      - Assert OID₁ == `OID_EC_PUBLIC_KEY` AND OID₂ == `OID_SECP384R1`. Otherwise raise `InvalidKeyTypeError`.
      - Do NOT validate the `BIT STRING` (uncompressed point, curve membership) — the consumer's `jwt.decode(..., algorithms=['ES384'])` is the ultimate trust anchor (threat T8).
      - Return the decoded PEM string on success.
    - Handler module must not import any third-party library. Only stdlib (`re`, `base64`, `binascii`, `urllib`, `enum`, `json`, `logging`).
    - _Requirements: R8.1, R8.5, R8.6, R8.7, R13.3_

  - [x] 2.12 Write unit tests for `validate_pem` and the DER walker
    - Create `tests/unit/test_der.py` — exercise the DER walker directly with hand-crafted TLV fixtures (valid 1-byte length, valid long-form length, truncated length, indefinite-form rejection, wrong tag rejection).
    - Create `tests/unit/test_validate_pem.py`:
      - Positive: use `cryptography.hazmat` (dev-dependency only) to generate SECP384R1 key pairs, serialize to PEM, assert `validate_pem` round-trips.
      - Negative: SECP256R1 PEM (wrong curve OID → `InvalidKeyTypeError`), SECP521R1 PEM (wrong curve OID), RSA PEM (wrong algorithm OID), truncated PEM body, PEM with wrong envelope headers (`PRIVATE KEY`, `CERTIFICATE`), non-UTF-8 bytes, empty bytes, PEM with a correct envelope but corrupted base64 body, PEM whose base64 body decodes but produces invalid DER.
    - All tests run with `uv run pytest tests/unit/`.
    - _Requirements: R8.5, R8.6, R8.7_

  - [x] 2.13 Write property test P3 — response validation rejects non-ES384-PEM
    - Create `tests/pbt/test_p3_response_validation.py`
    - Module docstring identifies the property: **P3 — Response validation: output is an ES384 public key in PEM form, else error**
    - **Property 3: Response validation rejects non-ES384-PEM**
    - **Validates: Requirements R8.1, R8.5, R8.6, R8.7**
    - Negative hypothesis strategy: `binary()` unconstrained bytes → assert `validate_pem(b)` always raises either `InvalidPemError` or `InvalidKeyTypeError` (never returns)
    - Positive hypothesis strategy: generate SECP384R1 PEMs on-the-fly via `cryptography.hazmat` and assert round-trip succeeds
    - Additional targeted strategies: PEM-shaped bytes with wrong curves (SECP256R1, SECP521R1), PEM-shaped RSA keys, PEMs with corrupted base64 payloads
    - _Requirements: R8.1, R8.5, R8.6, R8.7_

  - [x] 2.14 Implement the `handler` entry point
    - Function signature: `handler(event: dict, context) -> dict`
    - Follow the algorithmic pseudocode in design §"Main handler algorithm": validate payload → parse region from `context.invoked_function_arn` → build URL → fetch → validate PEM → return success or structured error
    - Catch every internal exception and map to a `{"error": <ErrorCode value>, "message": <sanitized>}` dict; no caller input echoed into `message`
    - Log at WARN/INFO/ERROR as appropriate; log `kid` only (no other caller-supplied values)
    - Handler must not raise — every path returns a dict
    - _Requirements: R5.3, R5.4, R5.5, R5.8, R6.1, R6.2, R6.3, R6.4, R8.1, R8.2, R8.3, R8.4, R8.5, R8.6, R10.1, R10.2, R10.3, R10.4_

  - [x] 2.15 Write property test P4 — no arbitrary-fetch primitive (highest-value property)
    - Create `tests/pbt/test_p4_no_arbitrary_fetch.py`
    - Module docstring identifies the property: **P4 — No arbitrary-fetch primitive: the URL passed to `fetch_pem` matches `AVA_URL_REGEX` or no fetch occurs**
    - **Property 4: No arbitrary-fetch primitive**
    - **Validates: Requirements R5.2, R6.1, R6.3, R7.1, R7.2**
    - Patch `fetch_pem` with a spy that records every URL it is called with and returns a canned valid SECP384R1 PEM on success
    - Hypothesis strategy for `event`: arbitrary dicts constructed from adversarial primitives
      - `kid` values drawn from: strings containing `/`, `..`, `%2e%2e`, `?`, `#`, `@`, `\`, whitespace (space, tab, CR, LF), null byte `\x00`, unicode confusables (Cyrillic `а`/`е`/`о`, fullwidth digits, RTL override U+202E), absurdly long strings (≥ 4 KiB), empty string, uppercase hex variants of valid UUIDs
      - dicts with extra keys holding adversarial values (unused by the handler but must not influence routing)
      - dicts where `kid` is not a string (int, list, None, nested dict)
    - Also generate a stream of `kid` values that DO match `KID_REGEX`, paired with varied `invoked_function_arn` context objects (commercial regions only — P4 asserts within the design's commercial-partition scope)
    - For every generated `(event, context)`:
      - Invoke `handler(event, context)`
      - Assert either: (a) the spy was never called (validation rejected), OR (b) every URL captured by the spy satisfies `AVA_URL_REGEX.fullmatch(url) is not None`
      - Assert no captured URL contains any substring from `event` values other than a `kid` that matches `KID_REGEX`
      - Assert no captured URL's hostname differs from `public-keys.prod.verified-access.<region>.amazonaws.com`
    - This test must not perform real network I/O under any branch
    - _Requirements: R5.2, R6.1, R6.3, R7.1, R7.2_

  - [x] 2.16 Write property test P5 — idempotence
    - Create `tests/pbt/test_p5_idempotence.py`
    - Module docstring identifies the property: **P5 — Idempotence: same `(region, kid)` → same response bytes**
    - **Property 5: Idempotence**
    - **Validates: Requirements R9.1, R9.2**
    - Patch `fetch_pem` with a deterministic function mapping `(region, kid)` → fixed PEM bytes
    - Hypothesis strategy: pairs of `(region, kid)` both matching their regexes
    - Invoke the handler twice for each pair and assert byte-identical responses
    - Additionally assert that the handler holds no cross-invocation state (no module-level mutable containers accumulate)
    - _Requirements: R9.1, R9.2_

- [x] 3. Checkpoint — handler correctness
  - Run the full test suite: `pytest tests/unit tests/pbt -v`
  - All unit tests must pass. All PBT tests P1–P5 must pass with Hypothesis's default settings (and ideally with `--hypothesis-profile=ci` using a larger `max_examples`)
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 4. Build the FetcherStack CDK module
  - [x] 4.1 Implement `FetcherStack` construct
    - Create `infra/fetcher_stack/stack.py` with a `FetcherStack(cdk.Stack)` class
    - Constructor parameters: `consumer_principal_arns: list[str]` (required)
    - Validate at synth time: reject empty list; reject any ARN not matching `^arn:aws:iam::\d{12}:(role|user)/.+$` (per R12.3, R12.4)
    - Create the Lambda function:
      - Runtime: `aws_lambda.Runtime.PYTHON_3_14` (if the installed `aws-cdk-lib` version lacks this enum, fall back to `Runtime("python3.14")` and document the version bump needed)
      - Architecture: `aws_lambda.Architecture.ARM_64`
      - **Code**: `lambda_.Code.from_asset("src/fetcher/")`. Because the handler is stdlib-only (task 2.11), CDK just zips and uploads the source directory. **No Docker bundler. No `pip install`. No `PythonFunction`. No subprocess at synth time.** Per R13.4.
      - No VPC config, no function URL, no event sources
      - Timeout: 10 seconds; memory: 256 MB (ample for a single HTTPS GET plus PEM shape+OID check)
      - Execution role: only `AWSLambdaBasicExecutionRole` managed policy
    - Emit one `aws_lambda.CfnPermission` per principal ARN, each scoped to `lambda:InvokeFunction` on this function
    - Emit `CfnOutput` named `FetcherFunctionArn` exporting the function ARN
    - _Requirements: R2.1, R2.3, R2.4, R2.5, R2.6, R4.1, R4.2, R4.3, R4.4, R4.5, R12.1, R12.2, R12.3, R12.4, R13.1, R13.2, R13.3, R13.4_

  - [x] 4.2 Write policy test P6 (partial — producer side)
    - Create `tests/policy/test_fetcher_stack_policies.py`
    - Module docstring identifies the property: **P6 (producer portion) — Fetcher resource policy and execution role are least-privilege**
    - **Property 6 (producer portion): Fetcher resource policy is scoped to declared consumer principals; execution role carries only basic execution**
    - **Validates: Requirements R2.4, R3.2, R4.1, R4.2, R4.3, R4.4, R4.5, R12.1, R12.2, R12.3, R12.4**
    - Synthesize a test `App` with a `FetcherStack` parameterized with two dummy consumer role ARNs
    - Use `aws_cdk.assertions.Template.from_stack(stack)` to assert:
      - Exactly two `AWS::Lambda::Permission` resources, each with `Action: lambda:InvokeFunction`, each with one of the provided principal ARNs
      - The `AWS::Lambda::Function` resource has no `VpcConfig`, no function URL sibling resource, and matches `Runtime: python3.14`, `Architectures: ["arm64"]`
      - The function's execution role has exactly the `AWSLambdaBasicExecutionRole` managed policy attached and no inline policies
      - No `AWS::Lambda::EventSourceMapping` resources exist in the template
      - No `AWS::Lambda::Url` resources exist in the template
      - No `AWS::ApiGateway::*` or `AWS::ElasticLoadBalancingV2::*` resources exist in the template
    - Separate negative-test: instantiate `FetcherStack` with `consumer_principal_arns=[]` and assert synthesis raises
    - Separate negative-test: instantiate `FetcherStack` with a syntactically invalid ARN and assert synthesis raises
    - _Requirements: R2.4, R3.2, R4.1, R4.2, R4.3, R4.4, R4.5, R12.1, R12.2, R12.3, R12.4, R13.1, R13.2_

- [ ] 5. Build the ConsumerStack CDK module
  - [x] 5.1 Implement `ConsumerStack` construct
    - Create `infra/consumer_stack/stack.py` with a `ConsumerStack(cdk.Stack)` class
    - Constructor parameters: `fetcher_function_arn: str` (required), `vpc_id: str` (required), `vpc_cidr: str` (required), `subnet_ids: list[str]` (required)
    - Look up the existing VPC with `aws_ec2.Vpc.from_vpc_attributes`; do not create a VPC
    - Create a security group allowing inbound HTTPS (443) from the supplied `vpc_cidr` to the VPCE ENIs
    - Create an `aws_ec2.InterfaceVpcEndpoint` for `aws_ec2.InterfaceVpcEndpointAwsService.LAMBDA_` in the supplied subnets with the security group attached
    - Attach an endpoint policy (IAM `PolicyDocument`) that allows `Principal: *`, `Action: lambda:InvokeFunction`, `Resource: fetcher_function_arn`, and denies everything else implicitly by having exactly this one statement
    - Do NOT create an IAM role — the adopter's existing workload role must include `lambda:InvokeFunction` on the fetcher ARN (documented in README)
    - Emit `CfnOutput` named `LambdaVpcEndpointId`
    - _Requirements: R1.1, R1.2, R1.3, R1.4, R1.5, R2.2, R3.3, R3.6_

  - [x] 5.2 Write policy test P6 (partial — consumer side)
    - Create `tests/policy/test_consumer_stack_policies.py`
    - Module docstring identifies the property: **P6 (consumer portion) — VPCE is scoped to exactly the Fetcher ARN**
    - **Property 6 (consumer portion): VPCE policy is least-privilege-scoped to the Fetcher ARN**
    - **Validates: Requirements R1.1, R1.2, R3.3, R3.6**
    - Synthesize a test `App` with a `ConsumerStack` parameterized with a dummy fetcher ARN, dummy VPC id, dummy VPC CIDR, and dummy subnet ids
    - Assert the synthesized template contains:
      - An `AWS::EC2::VPCEndpoint` of `VpcEndpointType: Interface` with a `PolicyDocument` whose only statement allows `lambda:InvokeFunction` on the dummy fetcher ARN and no other action or resource
      - No `AWS::IAM::Role` or `AWS::IAM::Policy` resources (workload role is the adopter's responsibility)
      - No `AWS::EC2::InternetGateway`, `AWS::EC2::NatGateway`, or `AWS::EC2::VPCGatewayAttachment` resources
      - A security group with an ingress rule on TCP 443 from the supplied VPC CIDR only
      - `CfnOutput` for `LambdaVpcEndpointId` (no `ConsumerWorkloadRoleArn` output)
    - _Requirements: R1.1, R1.2, R1.3, R1.5, R3.3, R3.6_

- [x] 6. Checkpoint — stacks synthesize cleanly
  - Run `cdk synth` against `app.py` with representative context values; assert no synth errors
  - Run `pytest tests/policy -v`; assert all policy tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [ ] 7. Author the README and reference consumer snippet
  - [x] 7.1 Write the README
    - Create `README.md` at repo root
    - Sections:
      - **What this is** — one-paragraph description framed as "customers operating air-gapped VPCs needing to validate AVA-signed JWTs." No internal product names, no customer names, no internal tracker links.
      - **Architecture** — include the HLD architecture diagram (Mermaid) from the design document; no internal links
      - **Scope** — explicit note that only the commercial partition (`aws`) is supported; GovCloud and China regions are out of scope
      - **Threat model summary** — concise restatement of T1/T4/T6 as the primary threats mitigated; do not copy the full internal threat table verbatim
      - **Deployment steps** — bootstrap CDK, deploy `FetcherStack` in the producer account, capture the `FetcherFunctionArn` output, deploy `ConsumerStack` in the consumer account with that ARN
      - **Consumer integration snippet** — see 7.2
      - **Error codes** — list the seven `ErrorCode` values and when each is returned
    - _Requirements: R15.3_

  - [x] 7.2 Author the reference consumer snippet
    - Include an embedded Python snippet in the README (not a deployed artifact) that:
      - Extracts `kid` from the JWT header via `jwt.get_unverified_header(token)["kid"]`
      - Maintains a process-local bounded LRU cache keyed by `kid`
      - On cache miss, invokes the fetcher via `boto3.client("lambda").invoke(FunctionName=<arn>, InvocationType="RequestResponse", Payload=json.dumps({"kid": kid}).encode())`, parses the response, and populates the cache
      - Cache size defaults to 10, overridable via `AVA_PEM_CACHE_SIZE` environment variable
      - Verifies the JWT via `jwt.decode(token, pem, algorithms=["ES384"])`
      - Verifies the `signer` claim equals the value of an `AVA_INSTANCE_ARN` environment variable
    - Keep the snippet free of any non-public names or internal URLs
    - _Requirements: R11.1, R11.2, R11.3, R11.4, R11.5_

- [ ] 8. Document the load-test procedure (P7)
  - [x] 8.1 Write the load-test README
    - Create `tests/load/README.md`
    - Document the measurement methodology (not executable CI):
      - Deploy both stacks in a scratch region
      - From an EC2 instance in the consumer VPC subnets, drive `N` cold invocations per minute against freshly-issued `kid` values (force cold starts by redeploying the fetcher between runs or by using provisioned concurrency at zero)
      - Record client-observed end-to-end latency from `invoke()` call to `Payload` decode
      - Compute p50, p95, p99; assert p99 < 120,000 ms against the 120 s JWT expiry budget
    - Include a parameterizable driver script reference (not committed as CI) and an analysis worksheet template
    - **Property 7: Rotation boundary — p99 cold-path resolution within 120 s**
    - **Validates: Requirements R14.1, R14.2**
    - _Requirements: R14.1, R14.2_

- [ ] 9. Minimal CI and linting
  - [x] 9.1 Add a GitHub Actions workflow
    - Create `.github/workflows/ci.yml` that runs on push and pull_request:
      - Install `uv` via `astral-sh/setup-uv@v4` (pinned major version)
      - Run `uv sync --frozen` to install exact versions from `uv.lock` (never allow lockfile drift in CI)
      - Run `uv run pytest tests/unit tests/pbt tests/policy -v`
      - Run `uv run cdk synth --all` with representative context values to verify synthesis
    - Do NOT run integration/load tests in CI
    - _Requirements: none (tooling)_

  - [x] 9.2 Add Ruff lint configuration
    - Add Ruff as a dev-dep via `uv add --dev ruff`
    - Add `[tool.ruff]` section to `pyproject.toml` with a sensible ruleset (E, F, I, UP, B)
    - Add a `uv run ruff check .` step to the CI workflow
    - _Requirements: none (tooling)_

- [x] 10. Final checkpoint — full suite green
  - Run `uv run pytest tests/unit tests/pbt tests/policy -v` and verify all tests pass
  - Run `uv run cdk synth --all` with representative context values and verify both stacks synthesize without invoking Docker or `pip` (per R13.4)
  - Verify README renders correctly and contains no references to internal systems, tracker IDs, customer names, or internal URLs
  - Verify `uv.lock` is committed and `uv sync --frozen` produces a working venv on a clean checkout
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for a minimal MVP.
- Each task references specific requirements for traceability.
- PBT tests for P1–P5 are core deliverables and are NOT marked optional — they are the load-bearing correctness evidence for the trust-critical handler.
- P6 is tested via `aws_cdk.assertions.Template` assertions against synthesized CloudFormation (two files: producer side in task 4.2, consumer side in task 5.2).
- P7 is a documented load-test procedure, not a CI-run test.
- No test is allowed to perform real network I/O; `fetch_pem` is mocked in every PBT.
- The Fetcher Lambda deployment package is **stdlib-only**. No third-party runtime dependencies, no Docker bundler, no `pip install` at synth time (R13.3, R13.4). `cryptography` is a dev-only dependency used by tests to generate PEM fixtures.
- Local dev and CI use **`uv`** with native commands (`uv add`, `uv sync`, `uv run`). Do not use `uv pip install` — it bypasses the project model and breaks lockfile reproducibility.

## Shell Command Rules (apply to every task)

These rules apply to any shell command any agent, subagent, or human collaborator runs while executing a task in this spec. They exist because long, inline, multi-line command strings tend to hang the shell and produce unclear failures.

- **Never use `python -c "<multi-line script>"` to run verification code.** Write the check as a proper test file under `tests/unit/` or `tests/pbt/` and invoke it with `pytest`. If a one-off check is genuinely throwaway, put it in `scripts/verify_<thing>.py` and run it with `uv run python scripts/verify_<thing>.py` — still as a real file on disk, not an inline string.
- **Never use `bash -c "<multi-line script>"`, embedded heredocs, or command strings with embedded newlines, backslash continuations (`\`), or backticks.** These reliably hang the IDE shell.
- **Keep command strings short and single-line.** One command, minimal quoting, no chaining with `&&` / `||` / `;` across more than two short commands. If you need more than that, put it in a script file and run the script.
- **Prefer dedicated tools over shell.** Use `fsWrite` / `strReplace` / `readFile` for file edits; use `pytest` for verification; only drop to bash for commands that genuinely need a shell.
- **Run pytest scoped, not across the whole tree during development.** Prefer `uv run pytest tests/unit/test_<thing>.py -v` or `uv run pytest tests/pbt/test_<thing>.py -v` over `uv run pytest`. Full-suite runs belong in CI (task 9.1) and checkpoint tasks.

If a verification step genuinely cannot be expressed as a short command against a real file on disk, stop and surface that to the user instead of reaching for an inline multi-line command.

## Open Questions

No blocking open questions. License choice is deferred to the downstream publication process (will likely be MIT-0 or equivalent); no code or task depends on the final license text. The previously-listed question about `cryptography` packaging strategy is resolved by the design decision to ship a stdlib-only fetcher.
