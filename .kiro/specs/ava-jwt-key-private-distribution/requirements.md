# Requirements Document

## Introduction

This feature specifies a controlled network bridge that enables workloads running in air-gapped VPCs (no Internet Gateway, no NAT) to validate AWS Verified Access (AVA) signed JWTs. AVA signs forwarded user claims as ES384 JWTs whose public signing keys are published only on an internet-reachable endpoint, which air-gapped workloads cannot reach.

The feature provides two CDK stacks: a **Fetcher Stack** deployed in a producer AWS account that hosts a narrowly-scoped Lambda function with internet egress, and a **Consumer Stack** deployed in the consumer AWS account that provisions an Interface VPC Endpoint for the Lambda service, an endpoint policy scoped to the fetcher ARN, and a security group for the endpoint ENIs. The Consumer Stack does not create an IAM role; the adopter's existing workload execution role must include `lambda:InvokeFunction` on the fetcher ARN. Workloads invoke the fetcher via `lambda:InvokeFunction`, supplying only a JWT `kid`; the fetcher derives its region from its own ARN, constructs the AVA URL server-side, fetches the PEM, validates its shape and key type, and returns it.

The feature is intentionally minimal. It must not become a generic egress primitive. Every authorization layer, validation step, and deployment choice documented below exists to keep this bridge narrow, auditable, and safe to ship as a public sample.

This document derives requirements from the approved design document for this feature. Each requirement's acceptance criteria map back to the design's correctness properties (P1–P7) so that testability is preserved end-to-end.

## Glossary

- **Air_Gapped_VPC**: A VPC provisioned with no Internet Gateway and no NAT Gateway. The only network egress path relevant to this feature is via Interface VPC Endpoints.
- **AVA**: AWS Verified Access. The AWS service whose JWTs this feature helps validate.
- **AVA_Public_Keys_Endpoint**: The public HTTPS endpoint `https://public-keys.prod.verified-access.<region>.amazonaws.com/<kid>` from which AVA signing public keys are retrieved.
- **Commercial_Partition**: The AWS partition identified by the `aws` ARN segment (i.e., not `aws-us-gov`, not `aws-cn`).
- **Consumer_Account**: The AWS account in which the air-gapped workload runs and in which the Consumer Stack is deployed.
- **Consumer_Stack**: The CDK stack deployed in the Consumer Account that provisions the Lambda Interface VPC Endpoint, its endpoint policy, and the security group. It does not create IAM roles; the workload's existing execution role must include the required `lambda:InvokeFunction` permission.
- **Consumer_Workload**: The application (EC2, ECS, Lambda, or other compute) running inside the Air_Gapped_VPC that must validate AVA JWTs.
- **Consumer_Workload_Role**: The IAM role assumed by the Consumer_Workload. It carries the `lambda:InvokeFunction` permission scoped to the Fetcher ARN.
- **ES384**: The JWT signing algorithm identifier for ECDSA using P-384 (`SECP384R1`) and SHA-384. The only algorithm AVA uses for its JWTs.
- **Fetcher**: The Lambda function deployed by the Fetcher_Stack. Its sole behavior is to fetch an AVA public key by `kid` and return it.
- **Fetcher_Stack**: The CDK stack deployed in the Producer_Account that provisions the Fetcher function, its execution role, its log group, and its resource policy.
- **Kid**: The JWT `kid` header parameter identifying an AVA signing key. Treated as a UUID-shaped string for the purposes of this feature.
- **PEM**: Privacy-Enhanced Mail encoding; the base64-wrapped text format used by AVA to publish its public keys.
- **Producer_Account**: The AWS account in which the Fetcher_Stack is deployed. May be the same as or different from the Consumer_Account.
- **Reference_Consumer_Snippet**: A documentation-only code snippet in the feature README showing how a workload integrates the Fetcher with PyJWT verification. Not shipped as deployed infrastructure.
- **Signer_ARN**: The ARN of the AVA instance that signed a JWT, carried in the `signer` claim and verified by the consumer.
- **UUID_Shape**: The lowercase hex pattern `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`.
- **VPCE_Policy**: The endpoint policy attached to the Lambda Interface VPC Endpoint in the Consumer Stack.

## Requirements

### Requirement 1: Workload operator deploys the sample without ambient internet egress

**User Story:** As a workload operator deploying this sample into an air-gapped environment, I want the feature to require no IGW and no NAT in the consumer VPC, so that the sample integrates with my existing air-gap posture without compromising it.

#### Acceptance Criteria

1. THE Consumer_Stack SHALL provision network connectivity to the Fetcher exclusively through an Interface VPC Endpoint for the Lambda service.
2. THE Consumer_Stack SHALL NOT create any Internet Gateway, NAT Gateway, or NAT Instance.
3. THE Consumer_Stack SHALL NOT require an Internet Gateway or NAT Gateway to exist in the target VPC as a deployment precondition.
4. THE Consumer_Stack SHALL accept an existing VPC identifier, VPC CIDR block, and subnet identifiers as inputs rather than creating a VPC.
5. THE Consumer_Stack SHALL emit the Lambda Interface VPC Endpoint ID as a CloudFormation output.

### Requirement 2: Workload operator deploys a two-stack cross-account topology

**User Story:** As a workload operator, I want the Fetcher and the Consumer-side resources to be deployable as two independent stacks in separate accounts, so that I can enforce account-boundary separation between the egress-capable tier and the air-gapped workload tier.

#### Acceptance Criteria

1. THE Fetcher_Stack SHALL be deployable independently of the Consumer_Stack.
2. THE Consumer_Stack SHALL accept the Fetcher function ARN as an input parameter.
3. THE Fetcher_Stack SHALL accept a list of Consumer_Workload_Role ARNs as an input parameter.
4. WHEN the Fetcher_Stack is deployed, THE Fetcher_Stack SHALL attach a resource policy to the Fetcher that authorizes `lambda:InvokeFunction` for each supplied Consumer_Workload_Role ARN and no other principals.
5. THE Fetcher_Stack SHALL emit the Fetcher function ARN as a CloudFormation output.
6. THE Fetcher_Stack and the Consumer_Stack SHALL be deployable to the same AWS region.

### Requirement 3: Security reviewer verifies three-layer authorization

**User Story:** As a security reviewer, I want Fetcher invocation to be gated by three independent authorization layers, so that no single misconfiguration can expose the Fetcher to unintended callers.

#### Acceptance Criteria

1. THE Consumer_Workload's existing execution role SHALL carry an IAM policy permitting `lambda:InvokeFunction` only on the Fetcher ARN. This policy is the adopter's responsibility; the Consumer_Stack does not create or manage the workload role.
2. THE Fetcher SHALL carry a resource policy permitting `lambda:InvokeFunction` only for principals listed in the Fetcher_Stack's Consumer_Workload_Role ARN parameter.
3. THE VPCE_Policy SHALL permit `lambda:InvokeFunction` only on the Fetcher ARN.
4. IF the Consumer_Workload_Role IAM policy denies an invocation, THEN THE system SHALL prevent the invocation from reaching the Fetcher.
5. IF the Fetcher resource policy denies an invocation, THEN THE system SHALL prevent the invocation from executing the Fetcher handler.
6. IF the VPCE_Policy denies an invocation, THEN THE system SHALL prevent the invocation from leaving the Air_Gapped_VPC.

### Requirement 4: Security reviewer verifies the Fetcher has no invocation surface other than `lambda:InvokeFunction`

**User Story:** As a security reviewer, I want the Fetcher to expose no HTTP or event-driven entry points, so that its only reachable surface is the IAM-authorized Lambda invoke path.

#### Acceptance Criteria

1. THE Fetcher SHALL NOT be configured with a Lambda function URL.
2. THE Fetcher SHALL NOT be fronted by an API Gateway, Application Load Balancer, or any other HTTP endpoint provisioned by the Fetcher_Stack.
3. THE Fetcher SHALL NOT be configured with any Lambda event source mapping.
4. THE Fetcher SHALL NOT be attached to any VPC.
5. THE Fetcher execution role SHALL carry only the `AWSLambdaBasicExecutionRole` managed policy for CloudWatch Logs.

### Requirement 5: Sample consumer invokes the Fetcher with a strict `{kid}`-only payload

**User Story:** As a sample consumer integrating against the Fetcher, I want the invocation contract to accept only a single `kid` field, so that no caller-supplied value influences network routing, destination, or URL construction.

#### Acceptance Criteria

1. THE Fetcher SHALL accept an invoke payload consisting of a JSON object containing exactly one field named `kid`.
2. THE Fetcher SHALL validate that the `kid` value is a string matching UUID_Shape before performing any network I/O.
3. IF the invoke payload is not a JSON object, THEN THE Fetcher SHALL return a structured error with code `InvalidKid`.
4. IF the invoke payload contains any key other than `kid`, THEN THE Fetcher SHALL return a structured error with code `ExtraFields`.
5. IF the invoke payload is missing the `kid` field, THEN THE Fetcher SHALL return a structured error with code `InvalidKid`.
6. IF the `kid` value is not a string, THEN THE Fetcher SHALL return a structured error with code `InvalidKid`.
7. IF the `kid` value does not match UUID_Shape, THEN THE Fetcher SHALL return a structured error with code `InvalidKid`.
8. WHEN the Fetcher returns a structured error, THE Fetcher SHALL NOT include caller-supplied input values in the error message field.

### Requirement 6: Fetcher derives region from its own ARN

**User Story:** As a security reviewer, I want the upstream URL's region segment to be derived from the Fetcher's own identity rather than caller input or environment variables, so that the region cannot be manipulated by callers or by deployment-time misconfiguration.

#### Acceptance Criteria

1. THE Fetcher SHALL derive the region used in upstream URL construction from the `invoked_function_arn` field of the Lambda context object.
2. THE Fetcher SHALL NOT read the upstream region from any environment variable.
3. THE Fetcher SHALL NOT accept a region, URL, hostname, scheme, or path component from the invoke payload.
4. IF the `invoked_function_arn` is malformed or does not carry a region segment matching the regional pattern `^[a-z]{2}-[a-z]+-\d+$`, THEN THE Fetcher SHALL return a structured error without performing network I/O.

### Requirement 7: Fetcher constructs the upstream URL as a pure function of derived region and validated `kid`

**User Story:** As a security reviewer, I want the outbound URL to be entirely determined by the derived region and the validated `kid`, so that the Fetcher cannot be coerced into fetching an attacker-controlled destination.

#### Acceptance Criteria

1. WHEN the region and `kid` have both been validated, THE Fetcher SHALL construct the upstream URL as `https://public-keys.prod.verified-access.<region>.amazonaws.com/<kid>`.
2. THE Fetcher SHALL issue outbound HTTPS requests only to hostnames matching `public-keys.prod.verified-access.<region>.amazonaws.com` where `<region>` matches the regional pattern.
3. THE Fetcher SHALL NOT follow HTTP redirects on the upstream request.
4. THE Fetcher SHALL send no caller-supplied header value on the upstream request.
5. THE Fetcher SHALL apply a request timeout of no more than 10 seconds to the upstream request.

### Requirement 8: Fetcher validates the upstream response is an ES384 PEM public key

**User Story:** As a sample consumer, I want the Fetcher to return only PEM material that parses as an ES384 public key, so that I never receive coerced or partially-valid data.

#### Acceptance Criteria

1. WHEN the upstream request returns HTTP status 200 and a response body whose shape indicates an ES384 (`SECP384R1`) public key in PEM form, THE Fetcher SHALL return a success response containing the `pem`, `kid`, and `region` fields.
2. IF the upstream request returns HTTP status 404, THEN THE Fetcher SHALL return a structured error with code `UpstreamNotFound`.
3. IF the upstream request returns any non-2xx, non-404 HTTP status, THEN THE Fetcher SHALL return a structured error with code `UpstreamError`.
4. IF the upstream request times out, THEN THE Fetcher SHALL return a structured error with code `UpstreamTimeout`.
5. IF the upstream response body does not decode as UTF-8 or does not conform to the PEM `SubjectPublicKeyInfo` envelope, THEN THE Fetcher SHALL return a structured error with code `InvalidPem`.
6. IF the upstream response body conforms to the PEM envelope but the key does not carry the `id-ecPublicKey` algorithm identifier with the `secp384r1` curve parameter, THEN THE Fetcher SHALL return a structured error with code `InvalidKeyType`.
7. THE Fetcher SHALL NOT return partial, normalized, or coerced PEM data under any failure mode.

### Requirement 9: Fetcher returns a deterministic response for the same `(region, kid)`

**User Story:** As a sample consumer that caches PEMs, I want the Fetcher's response for a given `(region, kid)` to be deterministic for as long as the upstream key is unchanged, so that client-side caching is safe.

#### Acceptance Criteria

1. WHEN two successful invocations resolve the same `(region, kid)` and the upstream returns the same bytes for both, THE Fetcher SHALL return byte-identical `pem`, `kid`, and `region` fields for both invocations.
2. THE Fetcher SHALL NOT maintain any cross-invocation state that causes the success response to vary for identical `(region, kid)` inputs.

### Requirement 10: Fetcher reports all failures as structured errors without raising unhandled exceptions

**User Story:** As a sample consumer, I want every Fetcher failure mode to arrive as a structured error payload, so that my client code has a single, uniform error-handling contract.

#### Acceptance Criteria

1. THE Fetcher SHALL return each failure mode as a JSON object containing an `error` field holding a defined error code and a `message` field holding a human-readable string.
2. THE Fetcher SHALL define the following error codes and use no others: `InvalidKid`, `ExtraFields`, `UpstreamNotFound`, `UpstreamError`, `UpstreamTimeout`, `InvalidPem`, `InvalidKeyType`.
3. THE Fetcher handler SHALL NOT allow any exception to escape the handler function.
4. WHEN the Fetcher logs a failure, THE Fetcher SHALL include the `kid` field in the log record and SHALL NOT include any other caller-supplied input value.

### Requirement 11: Sample consumer integrates with PyJWT using the documented snippet

**User Story:** As a sample consumer, I want a documented integration snippet showing how to invoke the Fetcher and complete JWT verification with PyJWT, so that I can adapt the pattern to my workload without guessing the contract.

#### Acceptance Criteria

1. THE feature README SHALL contain a Reference_Consumer_Snippet demonstrating JWT `kid` extraction from the JWT header prior to signature verification.
2. THE Reference_Consumer_Snippet SHALL demonstrate invocation of the Fetcher using `boto3.client("lambda").invoke` with `InvocationType="RequestResponse"` and a payload body of `{"kid": <kid>}`.
3. THE Reference_Consumer_Snippet SHALL demonstrate a client-side bounded LRU cache keyed by `kid`, with a configurable maximum size defaulting to 10 entries (overridable via the `AVA_PEM_CACHE_SIZE` environment variable).
4. THE Reference_Consumer_Snippet SHALL demonstrate verification using `jwt.decode(token, pem, algorithms=["ES384"])` with PyJWT.
5. THE Reference_Consumer_Snippet SHALL demonstrate verification that the JWT `signer` claim matches an expected AVA instance ARN supplied via the `AVA_INSTANCE_ARN` environment variable.

### Requirement 12: Operator of the producer account controls which consumer principals may invoke

**User Story:** As the operator of the Producer_Account, I want to express exactly which consumer principals may invoke the Fetcher, so that cross-account trust is explicit and auditable in code review.

#### Acceptance Criteria

1. THE Fetcher_Stack SHALL expose a construct parameter that accepts a list of IAM principal ARNs permitted to invoke the Fetcher.
2. WHEN the Fetcher_Stack is synthesized, THE Fetcher_Stack SHALL emit one `AWS::Lambda::Permission` resource per supplied principal ARN.
3. THE Fetcher_Stack SHALL reject synthesis if the list of permitted principal ARNs is empty.
4. THE Fetcher_Stack SHALL reject synthesis if any supplied principal ARN is not a syntactically valid IAM ARN.

### Requirement 13: Fetcher runs on `python3.14` on arm64 with no third-party runtime dependencies

**User Story:** As the operator of the Producer_Account, I want the Fetcher to run on the `python3.14` managed runtime on arm64 with no third-party runtime dependencies, so that the sample tracks the current runtime and arm64 pricing/performance and its deployment package is auditable as pure first-party code.

#### Acceptance Criteria

1. THE Fetcher_Stack SHALL configure the Fetcher function runtime as `python3.14`.
2. THE Fetcher_Stack SHALL configure the Fetcher function architecture as `arm64`.
3. THE Fetcher deployment package SHALL contain only modules from the `python3.14` standard library and first-party modules authored in this repository.
4. THE Fetcher_Stack SHALL package the Fetcher deployment artifact without invoking Docker, `pip`, or any other subprocess at synthesis time.

### Requirement 14: Cold-path key resolution completes within the JWT expiry window

**User Story:** As a sample consumer relying on JWTs with a 120-second expiry, I want cold-path key resolution to complete well within that window, so that a newly-rotated `kid` can be fetched and the JWT verified before expiry.

#### Acceptance Criteria

1. WHEN a cold-start invocation of the Fetcher resolves a previously-unseen `kid` for which upstream returns 200, THE system SHALL complete the end-to-end resolution from the Consumer_Workload issuing `invoke` to receiving the success response within 120 seconds at p99.
2. THE feature SHALL include a documented load-test procedure that measures p50 and p99 end-to-end cold-path latency against the 120-second budget.

### Requirement 15: The sample is packaged as CDK Python for commercial partitions

**User Story:** As a workload operator, I want the sample shipped as CDK Python infrastructure code targeting the commercial partition, so that I can deploy it with the toolchain the sample documents.

#### Acceptance Criteria

1. THE Fetcher_Stack and the Consumer_Stack SHALL be authored in CDK Python using `aws-cdk-lib` and `constructs`.
2. THE Fetcher_Stack SHALL construct the upstream URL using the `public-keys.prod.verified-access.<region>.amazonaws.com` hostname pattern and SHALL NOT encode the AWS Verified Access public-keys hostname for any non-commercial partition.
3. THE feature SHALL document in the README that GovCloud (`aws-us-gov`), China (`aws-cn`), and other non-commercial partitions are out of scope.

## Non-Requirements

The following items are explicitly out of scope for this feature and SHALL NOT be delivered as part of it:

1. **No reference consumer Lambda.** A deployable reference consumer Lambda is not part of this feature; the Reference_Consumer_Snippet is documentation only.
2. **No JWKS sync pattern.** An S3-backed JWKS synchronization pattern is not part of this feature.
3. **No support for non-commercial partitions.** GovCloud and China region deployments are not supported.
4. **No server-side caching.** The Fetcher does not cache PEMs across invocations; caching is the Consumer_Workload's responsibility.
5. **No retry loop inside the Fetcher.** Retry policy for transient upstream failures is the caller's responsibility.
6. **No alternative transport for Fetcher invocation.** HTTP function URLs, API Gateway, and ALB integrations are not part of this feature.
7. ~~**No Terraform translation.**~~ Terraform modules are now provided in `terraform/` alongside the CDK stacks.
