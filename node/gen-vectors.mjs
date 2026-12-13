// Synthetic, low-entropy fixtures that STILL match our detectors but don't trip
// GitHub push protection (real-format sample keys do).
import { scan, shannonEntropy } from "./dist/index.js";
import { writeFileSync } from "node:fs";
const samples = [
  { name: "aws", text: "const k='AKIATESTTESTTESTTEST'", expect: ["AWS_ACCESS_KEY"] },           // AKIA + 16 'TEST...'
  { name: "github", text: "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", expect: ["GITHUB_TOKEN"] }, // ghp_ + 36 a's
  { name: "slack", text: "xoxb-0000000000", expect: ["SLACK_TOKEN"] },
  { name: "google", text: "AIza00000000000000000000000000000000000", expect: ["GOOGLE_API_KEY"] }, // AIza + 35 '0'
  { name: "private-key", text: "-----BEGIN PRIVATE KEY-----", expect: ["PRIVATE_KEY_BLOCK"] },
  { name: "stripe", text: "sk_test_0000000000000000", expect: ["STRIPE_KEY"] },                   // test key, 16 '0'
  { name: "jwt", text: "eyJaaaaaaaaaa.bbbbbbbbbb.cccccccccc", expect: ["JWT"] },
  { name: "benign", text: "just a normal sentence with no secrets here", expect: [] },
];
const entropySamples = [
  { text: "aaaa", entropy: shannonEntropy("aaaa") },
  { text: "abcd", entropy: shannonEntropy("abcd") },
  { text: "Zx9Q2mNp7Rt4Vw8Yb3Kc6Ld1Fg5Hj0Aa", entropy: shannonEntropy("Zx9Q2mNp7Rt4Vw8Yb3Kc6Ld1Fg5Hj0Aa") },
];
const cases = samples.map((s) => {
  const found = [...new Set(scan(s.text).map((m) => m.ruleId))].sort();
  return { name: s.name, text: s.text, expect: s.expect, found };
});
writeFileSync("../spec/vectors/secrets-v1.json", JSON.stringify({
  $comment: "All fixtures are SYNTHETIC low-entropy placeholders (see gen-vectors.mjs). Ports must detect every rule id in `expect`.",
  cases, entropy: entropySamples.map((e) => ({ text: e.text, entropy: Number(e.entropy.toFixed(4)) })),
}, null, 2) + "\n");
console.log("regenerated synthetic vectors");
for (const c of cases) console.log(" ", c.name, "->", c.found.join(",") || "(none)");
