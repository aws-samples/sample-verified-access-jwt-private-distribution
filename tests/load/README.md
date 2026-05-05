# Load Test: Cold-Path Key Resolution (Property 7)

**Property 7: Rotation boundary — p99 cold-path resolution within 120 s**

**Validates: Requirements R14.1, R14.2**

This document describes the measurement methodology for verifying that a cold-start
invocation of the Fetcher resolves a previously-unseen `kid` well within the 120-second
JWT expiry window. This is documentation only — it is not executable CI.

---

## Latency Budget (from design document)

| Phase                          | p99 budget |
|--------------------------------|------------|
| Lambda cold start (arm64, python3.14) | ≤ 1 000 ms |
| HTTPS GET to AVA endpoint      | ≤ 500 ms   |
| PEM parse + return             | ≤ 50 ms    |
| VPCE + network round-trip      | ≤ 200 ms   |
| **Total cold-path p99**        | **≤ 1 750 ms** |

The total budget of ~1.75 s is well within the 120 s JWT `exp` window. The load test
exists to confirm this budget holds under realistic conditions and to catch regressions
if the runtime, architecture, or network topology changes.

---

## Prerequisites

1. **Scratch AWS accounts.** Deploy both stacks (FetcherStack and ConsumerStack) in a
   scratch region. Do not run load tests against production infrastructure.
2. **EC2 driver instance.** Launch an EC2 instance (or ECS task) in the consumer VPC
   subnets — the same subnets that host the Lambda Interface VPC Endpoint. The driver
   must use the `ConsumerWorkloadRole` so that its invoke path matches the production
   data flow exactly (VPC → VPCE → PrivateLink → Fetcher).
3. **boto3 and Python.** The driver script uses `boto3` to invoke the Fetcher and
   Python's `time` module for latency measurement.
4. **Valid `kid` values.** Obtain one or more real `kid` values from an AVA-signed JWT
   in the target region. Alternatively, use synthetic UUIDs — the Fetcher will return
   `UpstreamNotFound` for unknown kids, but the cold-start and network path are still
   exercised. For full end-to-end measurement (including the AVA GET), use real kids.

---

## Forcing Cold Starts

Each measurement must capture a genuine cold start. Use one of these approaches:

- **Redeploy the Fetcher between runs.** A `cdk deploy FetcherStack` (or
  `aws lambda update-function-configuration` with a dummy env-var change) forces
  Lambda to discard all warm execution environments.
- **Provisioned concurrency at zero.** Set provisioned concurrency to 0 and wait for
  existing environments to drain (Lambda reclaims idle environments within ~15 min).
  Then invoke.
- **Unique function alias per batch.** Publish a new version + alias before each batch;
  invoke via the alias. New aliases have no warm environments.

Whichever method you choose, verify cold starts by checking the `Init Duration` field
in the corresponding CloudWatch Logs `REPORT` line.

---

## Measurement Procedure

1. Deploy both stacks in the scratch region.
2. SSH / connect to the driver instance in the consumer VPC.
3. For each measurement round:
   a. Force a cold start (see above).
   b. Record `t_start` immediately before calling `lambda_client.invoke(...)`.
   c. Read and decode the `Payload` from the invoke response.
   d. Record `t_end` immediately after the payload is decoded.
   e. Compute `latency_ms = (t_end - t_start) * 1000`.
   f. Log `latency_ms`, the `kid` used, and whether the response was success or error.
4. Repeat for `N` invocations (recommended: N ≥ 200 for stable percentile estimates).
5. Compute p50, p95, and p99 from the collected latency samples.
6. **Pass criterion:** p99 < 120 000 ms (the JWT expiry budget). The design target is
   p99 ≤ 1 750 ms; anything above ~5 000 ms warrants investigation even though it
   still passes the hard 120 s gate.

---

## Driver Script Reference

The script below is a parameterizable reference. Adapt it to your environment. It is
**not committed as CI** — copy it to the driver instance and run manually.

```python
#!/usr/bin/env python3
"""
Cold-path latency driver for AVA JWT Key Fetcher (Property 7).

Usage:
    python driver.py \
        --fetcher-arn arn:aws:lambda:us-east-1:123456789012:function:Fetcher \
        --kid <uuid> \
        --rounds 200

Each round forces a cold start by updating a dummy env var on the Fetcher,
waits briefly, then measures end-to-end invoke latency.
"""

import argparse
import json
import time
import uuid
import statistics

import boto3


def force_cold_start(lambda_client, function_arn: str) -> None:
    """Update a dummy env var to force Lambda to recycle execution environments."""
    # Get current configuration
    config = lambda_client.get_function_configuration(FunctionName=function_arn)
    env_vars = config.get("Environment", {}).get("Variables", {})
    env_vars["_COLD_START_NONCE"] = str(uuid.uuid4())
    lambda_client.update_function_configuration(
        FunctionName=function_arn,
        Environment={"Variables": env_vars},
    )
    # Wait for the update to propagate
    waiter = lambda_client.get_waiter("function_updated_v2")
    waiter.wait(FunctionName=function_arn)
    # Brief pause to let old environments drain
    time.sleep(2)


def measure_invoke(lambda_client, function_arn: str, kid: str) -> dict:
    """Invoke the Fetcher and return timing + response metadata."""
    payload = json.dumps({"kid": kid}).encode()

    t_start = time.monotonic()
    response = lambda_client.invoke(
        FunctionName=function_arn,
        InvocationType="RequestResponse",
        Payload=payload,
    )
    body = json.loads(response["Payload"].read())
    t_end = time.monotonic()

    latency_ms = (t_end - t_start) * 1000
    return {
        "kid": kid,
        "latency_ms": round(latency_ms, 2),
        "success": "pem" in body,
        "error": body.get("error"),
    }


def main():
    parser = argparse.ArgumentParser(description="Cold-path latency driver (P7)")
    parser.add_argument("--fetcher-arn", required=True, help="Fetcher Lambda ARN")
    parser.add_argument("--kid", required=True, help="AVA kid (UUID) to resolve")
    parser.add_argument("--rounds", type=int, default=200, help="Number of cold invocations")
    parser.add_argument("--skip-cold-start", action="store_true",
                        help="Skip forced cold start (for warm-path baseline)")
    args = parser.parse_args()

    lambda_client = boto3.client("lambda")
    results = []

    for i in range(1, args.rounds + 1):
        if not args.skip_cold_start:
            force_cold_start(lambda_client, args.fetcher_arn)

        result = measure_invoke(lambda_client, args.fetcher_arn, args.kid)
        results.append(result)
        status = "OK" if result["success"] else result["error"]
        print(f"[{i}/{args.rounds}] {result['latency_ms']:.1f} ms  {status}")

    # --- Analysis ---
    latencies = [r["latency_ms"] for r in results]
    latencies_sorted = sorted(latencies)

    p50 = statistics.median(latencies)
    p95_idx = int(len(latencies_sorted) * 0.95) - 1
    p99_idx = int(len(latencies_sorted) * 0.99) - 1
    p95 = latencies_sorted[max(0, p95_idx)]
    p99 = latencies_sorted[max(0, p99_idx)]

    print("\n--- Results ---")
    print(f"Rounds:  {len(latencies)}")
    print(f"p50:     {p50:.1f} ms")
    print(f"p95:     {p95:.1f} ms")
    print(f"p99:     {p99:.1f} ms")
    print(f"min:     {min(latencies):.1f} ms")
    print(f"max:     {max(latencies):.1f} ms")
    print()

    HARD_LIMIT_MS = 120_000
    DESIGN_TARGET_MS = 5_000  # investigate above this even though hard limit is 120s

    if p99 < DESIGN_TARGET_MS:
        print(f"PASS  p99 ({p99:.1f} ms) < design target ({DESIGN_TARGET_MS} ms)")
    elif p99 < HARD_LIMIT_MS:
        print(f"WARN  p99 ({p99:.1f} ms) exceeds design target but within JWT budget")
    else:
        print(f"FAIL  p99 ({p99:.1f} ms) >= JWT expiry budget ({HARD_LIMIT_MS} ms)")


if __name__ == "__main__":
    main()
```

---

## Analysis Worksheet Template

Copy the table below into a spreadsheet or markdown file to record results across runs.

| Run date   | Region      | Rounds | Cold-start method       | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Pass/Fail | Notes |
|------------|-------------|--------|-------------------------|----------|----------|----------|----------|-----------|-------|
| YYYY-MM-DD | us-east-1   | 200    | env-var update          |          |          |          |          |           |       |
| YYYY-MM-DD | eu-west-1   | 200    | redeploy                |          |          |          |          |           |       |
| YYYY-MM-DD | ap-southeast-1 | 200 | provisioned-concurrency |          |          |          |          |           |       |

**Pass criteria:**
- **Hard gate:** p99 < 120 000 ms (JWT expiry budget)
- **Design target:** p99 ≤ 1 750 ms (sum of phase budgets)
- **Investigation threshold:** p99 > 5 000 ms (still passes hard gate but warrants root-cause analysis)

**Columns to add for deeper analysis:**
- `Init Duration (ms)` — from CloudWatch `REPORT` line, isolates Lambda cold-start overhead
- `AVA GET latency (ms)` — if instrumented in the Fetcher via structured logging
- `Success rate (%)` — fraction of invocations returning a `pem` field
- `Error breakdown` — count per `ErrorCode` for non-success invocations

---

## Interpreting Results

- **p99 within design target (≤ 1 750 ms):** The system is healthy. No action needed.
- **p99 between 1 750 ms and 5 000 ms:** Check whether the regression is in Lambda
  cold start (runtime update?), AVA endpoint latency (regional variance?), or VPCE
  overhead (security group / route table misconfiguration?). Use the phase-level
  breakdown to isolate.
- **p99 between 5 000 ms and 120 000 ms:** The hard gate still passes, but something
  is significantly degraded. Likely causes: Lambda runtime regression, AVA endpoint
  degradation, or network path issue. Escalate.
- **p99 ≥ 120 000 ms:** Hard failure. JWTs will expire before verification completes.
  This should not happen under normal conditions — investigate immediately.

---

## Scope and Limitations

- This procedure measures the **cold path only** (cache miss → Fetcher invoke → AVA
  GET → PEM validation → response). Warm-path latency (cache hit, no invoke) is
  sub-millisecond and not measured here.
- Results are region-dependent. AVA endpoint latency varies by region. Run the test in
  each region you plan to deploy to.
- The driver script requires `lambda:InvokeFunction` and
  `lambda:UpdateFunctionConfiguration` permissions. The latter is needed only for the
  env-var cold-start forcing method.
- This is a manual procedure, not automated CI. The Fetcher's correctness properties
  (P1–P6) are covered by automated tests; P7 requires real infrastructure and is
  validated during pre-launch testing.
