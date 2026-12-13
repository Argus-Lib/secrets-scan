import { describe, expect, it } from "vitest";
import { scan, shannonEntropy } from "../src/scan.js";

describe("known rules", () => {
  it("detects AWS access key", () => {
    const m = scan("const k = 'AKIATESTTESTTESTTEST';");
    expect(m.some((x) => x.ruleId === "AWS_ACCESS_KEY")).toBe(true);
  });
  it("detects GitHub token", () => {
    const m = scan("token: ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    expect(m.some((x) => x.ruleId === "GITHUB_TOKEN")).toBe(true);
  });
  it("detects private key block", () => {
    const m = scan("-----BEGIN RSA PRIVATE KEY-----\nMIIE...");
    expect(m.some((x) => x.ruleId === "PRIVATE_KEY_BLOCK")).toBe(true);
  });
  it("redacts previews", () => {
    const m = scan("AKIATESTTESTTESTTEST");
    expect(m[0]!.preview).not.toContain("IOSFODNN7");
    expect(m[0]!.preview).toContain("*");
  });
});

describe("benign text", () => {
  it("does not flag ordinary text", () => {
    expect(scan("Hello world, this is a normal sentence about security.").length).toBe(0);
  });
  it("does not flag a short hash-like word", () => {
    expect(scan("id=abc123").length).toBe(0);
  });
});

describe("entropy", () => {
  it("computes shannon entropy", () => {
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBeCloseTo(2, 5);
  });
  it("flags a high-entropy random token", () => {
    const m = scan("key = 'Zx9Q2mNp7Rt4Vw8Yb3Kc6Ld1Fg5Hj0Aa'");
    expect(m.some((x) => x.ruleId === "HIGH_ENTROPY")).toBe(true);
  });
});
