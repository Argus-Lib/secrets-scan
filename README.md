# secrets-scan — committed-secret detection

> Part of the [Argus](https://github.com/Argus-Lib) security family.

Detects secrets in source, logs, and CI artifacts via **vendor patterns** (AWS,
GitHub, Slack, Google, Stripe, JWT, private keys, bearer tokens) plus **Shannon
entropy** for unknown high-entropy strings. Every language reproduces the same
detections from the shared [`spec/vectors`](spec/vectors).

## Layout

```
secrets-scan/
├── spec/vectors/        # samples + expected rule ids + entropy values
├── node/                # TS reference (known rules + entropy + overlap-suppression)
├── python/  go/  rust/  php/  ruby/   # ports, same detections
├── java/  cpp/  zig/    # skeletons
```

## Node quick start

```ts
import { scan } from "@argus/secrets-scan";

const hits = scan(fileContents);
// [{ ruleId: "AWS_ACCESS_KEY", index, preview: "AKIA************MPLE" }, …]
if (hits.length) fail(`found ${hits.length} secrets`);
```

Previews are **redacted** — the full secret is never echoed.

## Pattern coverage

`AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `SLACK_TOKEN`, `GOOGLE_API_KEY`,
`PRIVATE_KEY_BLOCK`, `JWT`, `STRIPE_KEY`, `BEARER_AUTH`, plus `HIGH_ENTROPY`
(generic, entropy ≥ 4.5 bits/char, length ≥ 20, de-overlapped with known rules).

## Conformance

```bash
make conformance   # every port matches spec/vectors/secrets-v1.json
```

Verified ports: **Node · Python · Go · Rust · Ruby · PHP**.

## What it does NOT do

- **Regex + entropy is high-recall, not zero-false-positive.** Review before rotating in bulk.
- Entropy flags random-looking non-secrets → tune the threshold in your CI.
- A secret split across lines or base64-wrapped may evade it.
- Not a substitute for pre-commit hooks + short-lived credentials; this is the safety net, not the whole strategy.

## License

Apache-2.0.
