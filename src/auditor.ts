import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface AuditReport {
  scannedFiles: number;
  totalFindings: number;
  bySeverity: Record<Severity, number>;
  findings: Finding[];
}

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const TARGET_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".conf", ".sh", ".yaml", ".yml", ".env", ".pem", ".key"]);

export function lintTlsSource(content: string, fileLabel = "client.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;

    if (/\brejectUnauthorized\s*:\s*false\b/.test(raw) || /\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS001-REJECT-UNAUTHORIZED-FALSE",
        severity: "critical",
        message: "Node.js TLS certificate verification is disabled (MITM vulnerability).",
        fix: "Remove rejectUnauthorized: false / NODE_TLS_REJECT_UNAUTHORIZED=0 and trust the CA properly.",
      });
    }

    if (/\bverify\s*=\s*False\b/.test(raw) || /_create_unverified_context/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS002-PYTHON-VERIFY-FALSE",
        severity: "critical",
        message: "Python TLS verification is disabled (verify=False or unverified SSL context).",
        fix: "Set verify=True or pass a custom CA bundle path.",
      });
    }

    if (/\bInsecureSkipVerify\s*:\s*true\b/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS003-GO-INSECURE-SKIP-VERIFY",
        severity: "critical",
        message: "Go tls.Config sets InsecureSkipVerify: true (disables server certificate validation).",
        fix: "Remove InsecureSkipVerify: true and configure RootCAs.",
      });
    }

    if (/\b(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)\b(?!\.[23])/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS004-LEGACY-TLS-PROTOCOL",
        severity: "high",
        message: "Deprecated SSL/TLS protocol (SSLv2/SSLv3/TLSv1.0/TLSv1.1) enabled.",
        fix: "Restrict protocols to TLSv1.2 and TLSv1.3 only.",
      });
    }

    if (/\b(?:RC4|3DES|DES-CBC|EXP-|NULL-SHA|MD5)\b/.test(raw) && /cipher/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS005-WEAK-CIPHER-SUITE",
        severity: "high",
        message: "Weak or broken TLS cipher suite (RC4/3DES/DES/EXPORT/NULL/MD5) configured.",
        fix: "Use modern AEAD ciphers (ECDHE-ECDSA-AES128-GCM-SHA256, TLS_AES_256_GCM_SHA384).",
      });
    }

    if (/\bcurl\b[^|\n]*(?:\s-k\b|\s--insecure\b)/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS006-CURL-INSECURE-FLAG",
        severity: "high",
        message: "curl invoked with -k / --insecure, bypassing TLS certificate checks.",
        fix: "Remove -k/--insecure and use --cacert if connecting to an internal CA.",
      });
    }

    if (/-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS007-HARDCODED-PRIVATE-KEY",
        severity: "critical",
        message: "Private key material committed directly to repository.",
        fix: "Revoke/rotate the key immediately and inject TLS keys at runtime via secrets/Vault.",
      });
    }

    if (/[?&](?:sslmode=disable|ssl=false)\b/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS008-PLAINTEXT-DB-DSN",
        severity: "medium",
        message: "Database connection string explicitly disables TLS (sslmode=disable / ssl=false).",
        fix: "Use sslmode=require or sslmode=verify-full for production database connections.",
      });
    }

    if (/\bwget\b[^|\n]*--no-check-certificate\b/.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS009-WGET-NO-CHECK-CERT",
        severity: "high",
        message: "wget invoked with --no-check-certificate, disabling TLS certificate validation.",
        fix: "Remove --no-check-certificate and supply --ca-certificate for private CAs.",
      });
    }

    if (/\bGIT_SSL_NO_VERIFY\s*=\s*['"]?(?:true|1)['"]?/i.test(raw)) {
      findings.push({
        file: fileLabel,
        line: lineNo,
        rule: "TLS010-GIT-SSL-NO-VERIFY",
        severity: "critical",
        message: "GIT_SSL_NO_VERIFY disables TLS certificate checks for git clone/fetch (supply-chain MITM risk).",
        fix: "Remove GIT_SSL_NO_VERIFY and configure http.sslCAInfo with your corporate CA bundle.",
      });
    }
  });

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(entry.name)) continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile() && TARGET_EXTS.has(path.extname(entry.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    const rel = path.relative(baseDir, fp) || path.basename(fp);
    findings.push(...lintTlsSource(fs.readFileSync(fp, "utf8"), rel));
  }
  return buildReport(findings, files.length);
}

export function buildDemoReport(): AuditReport {
  const demo = `const agent = new https.Agent({ rejectUnauthorized: false });
requests.get("https://api.example.com", verify=False)
tlsCfg := &tls.Config{InsecureSkipVerify: true}
ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
ssl_ciphers RC4:HIGH:!aNULL;
curl -k https://internal.example.com/health
DATABASE_URL="postgres://user:pass@db:5432/app?sslmode=disable"
`;
  return buildReport(lintTlsSource(demo, "infra/tls.conf"), 1);
}
