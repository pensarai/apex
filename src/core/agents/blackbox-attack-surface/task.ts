import { join } from "node:path";
import type { SessionInfo } from "../../session";
import { MOBILE_OTP_PROMPT_GUIDANCE } from "../authentication-agent/mobileOtpPrompt";

export function buildBlackboxPrompt(
  target: string,
  session: SessionInfo,
): string {
  const scopeConstraints = session.config?.scopeConstraints;
  const authenticationInstructions = session.config?.authenticationInstructions;
  const enumerateSubdomains = session.config?.enumerateSubdomains ?? false;
  const operatorPrompt = session.config?.prompt;

  const cm = session.credentialManager;
  const credBlock = cm?.formatForPrompt();
  const firstRef = cm?.listReferences()[0];
  const loginTarget = firstRef?.loginUrl ?? target;

  // --- Authentication block ---
  let authBlock: string;

  if (credBlock) {
    const parts: string[] = [];
    if (authenticationInstructions) {
      parts.push(
        `<authentication_instructions>\n${authenticationInstructions}\n</authentication_instructions>`,
      );
    }
    parts.push(credBlock);

    authBlock = `⚠️ AUTHENTICATION CREDENTIALS PROVIDED — YOU MUST LOG IN FIRST.

Your FIRST tool call must be: browser_navigate to ${loginTarget}
Then use browser tools to authenticate. Pass the credentialId to delegate_to_auth_subagent — secrets are resolved automatically.
For browser_fill on password/secret fields, use credentialId + credentialField instead of raw values.
${MOBILE_OTP_PROMPT_GUIDANCE}

Do NOT run curl, nmap, dig, or any other command before completing login.
Include authentication information with EVERY target that requires it in your final report.

${parts.join("\n\n")}`;
  } else if (authenticationInstructions) {
    authBlock = `⚠️ AUTHENTICATION INSTRUCTIONS PROVIDED — YOU MUST LOG IN FIRST.

Your FIRST tool call must be: browser_navigate to ${loginTarget}

Do NOT run curl, nmap, dig, or any other command before completing login.
Include authentication information with EVERY target that requires it in your final report.

<authentication_instructions>
${authenticationInstructions}
</authentication_instructions>`;
  } else {
    authBlock = `AUTHENTICATION: No credentials provided. Skip Phase 1 and proceed with unauthenticated discovery.
Note any login pages you find as assets and flag them for pentest agents.`;
  }

  // --- Scope block ---
  const scopeRules = scopeConstraints?.strictScope
    ? `STRICT IMMUTABLE SCOPE — Connect only to exact allowed hosts and ports. Discovery and redirects never widen this run.`
    : `UNRESTRICTED LOCAL MODE — No host boundary was supplied by the caller.`;

  // --- Subdomain enumeration block ---
  const subdomainBlock = enumerateSubdomains
    ? `SUBDOMAIN CANDIDATE DISCOVERY: ENABLED — Use brokered/passive evidence only. Never connect to a candidate that is absent from the immutable scope.`
    : `SUBDOMAIN ENUMERATION: DISABLED — Skip Phase 2 entirely. Focus only on the provided target URL.`;

  const startDirective =
    credBlock || authenticationInstructions
      ? `Begin NOW by logging in. Your first tool call must be browser_navigate to ${loginTarget}. After login, continue with the remaining phases.`
      : `Begin attack surface analysis now. Follow the phases defined in your system prompt in order.`;

  const operatorGuidanceBlock = operatorPrompt
    ? `\n## Operator Guidance\n${operatorPrompt}\n`
    : "";

  return `TARGET: ${target}

Session: ${session.id}
Assets directory: ${join(session.rootPath, "assets")}

${authBlock}

SCOPE:
${scopeRules}

${subdomainBlock}
${operatorGuidanceBlock}
${startDirective}`;
}
