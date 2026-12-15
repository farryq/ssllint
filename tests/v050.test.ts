import { describe, expect, it } from "vitest";
import { lintTlsSource } from "../src/auditor.js";

describe("ssllint v0.5.0 wget & GIT_SSL_NO_VERIFY rules", () => {
  it("flags wget --no-check-certificate and GIT_SSL_NO_VERIFY=true", () => {
    const src = `wget --no-check-certificate https://example.com/a.sh\nGIT_SSL_NO_VERIFY=true git clone https://example.com/r.git\n`;
    const findings = lintTlsSource(src, "deploy.sh");
    expect(findings.some((f) => f.rule === "TLS009-WGET-NO-CHECK-CERT")).toBe(true);
    expect(findings.some((f) => f.rule === "TLS010-GIT-SSL-NO-VERIFY")).toBe(true);
  });
});
