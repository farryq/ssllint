import { describe, expect, it } from "vitest";
import { buildDemoReport, lintTlsSource } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("ssllint", () => {
  it("catches TLS verification bypasses, legacy protocols, weak ciphers, curl -k, and sslmode=disable", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("TLS001-REJECT-UNAUTHORIZED-FALSE")).toBe(true);
    expect(rules.has("TLS002-PYTHON-VERIFY-FALSE")).toBe(true);
    expect(rules.has("TLS003-GO-INSECURE-SKIP-VERIFY")).toBe(true);
    expect(rules.has("TLS004-LEGACY-TLS-PROTOCOL")).toBe(true);
    expect(rules.has("TLS005-WEAK-CIPHER-SUITE")).toBe(true);
    expect(rules.has("TLS006-CURL-INSECURE-FLAG")).toBe(true);
    expect(rules.has("TLS008-PLAINTEXT-DB-DSN")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });

  it("detects committed PEM private keys", () => {
    const findings = lintTlsSource("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n", "cert.pem");
    expect(findings.some((f) => f.rule === "TLS007-HARDCODED-PRIVATE-KEY")).toBe(true);
  });
});
