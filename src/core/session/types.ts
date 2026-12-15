import { z } from "zod";
import { AttackPathSchema } from "../../lib/attack-path/types";
import { CweEntrySchema, ValidatedCweEntrySchema } from "../../lib/cwe/types";
import { EvidenceFileEntrySchema } from "../../lib/evidence/types";

/**
 * Supported vulnerability classes for testing
 */
export type VulnerabilityClass =
  | "sqli" // SQL/NoSQL Injection
  | "idor" // IDOR/Authorization/Access Control
  | "xss" // Cross-Site Scripting
  | "command-injection" // Command/OS Injection
  | "lfi" // Local File Inclusion / Path Traversal
  | "ssrf" // Server-Side Request Forgery
  | "crypto" // Cryptographic vulnerabilities (malleability, padding oracle, weak algorithms)
  | "cve" // Known CVE exploitation (version-specific vulnerabilities)
  | "generic"; // XXE, SSTI, CSRF, etc.

/**
 * Authentication information for testing
 */
export interface AuthenticationInfo {
  method: string; // e.g., "cookie-based session", "bearer token"
  details: string; // How to authenticate
  credentials?: string; // username:password
  cookies?: string; // Session cookies
  headers?: string; // Auth headers
}

/**
 * Zod schema for document_vulnerability tool input
 */
export const DocumentFindingSchema = z.object({
  title: z.string().describe("Clear, concise finding title"),
  severity: z.preprocess(
    (val) => {
      if (typeof val === "string") {
        const upper = val.toUpperCase();
        if (upper.includes("CRITICAL")) return "CRITICAL";
        if (upper.includes("HIGH")) return "HIGH";
        if (upper.includes("MEDIUM")) return "MEDIUM";
        if (upper.includes("LOW")) return "LOW";
      }
      return val;
    },
    z.enum(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
  ),
  description: z.string().describe("Detailed technical description"),
  impact: z.string().describe("Potential impact if exploited"),
  evidence: z
    .string()
    .describe("Evidence/proof of vulnerability including POC output"),
  endpoint: z
    .string()
    .describe("Full URL endpoint (e.g., https://example.com/api/endpoint)"),
  pocPath: z
    .string()
    .describe("Relative path to POC script (e.g., pocs/poc_sqli_login.sh)"),
  remediation: z.string().describe("Steps to fix the vulnerability"),
  references: z.string().optional().describe("CVE, CWE, or related references"),
  cwes: z.array(ValidatedCweEntrySchema.or(CweEntrySchema)).optional(),
  evidenceFiles: z.array(EvidenceFileEntrySchema).optional(),
  attackPath: AttackPathSchema.optional().describe(
    "Ordered multi-application hop chain when the finding spans System members",
  ),
});
