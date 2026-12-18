import { tool } from "ai";
import { z } from "zod";
import type {
  BrowserBackend,
  BrowserClickResult,
  BrowserConsoleResult,
  BrowserCookiesResult,
  BrowserEvaluateResult,
  BrowserFillResult,
  BrowserNavigateResult,
  BrowserScreenshotResult,
  BrowserSnapshotResult,
} from "./backends/types";

const BrowserNavigateInput = z.object({
  url: z.string().describe("Full URL to navigate to"),
  toolCallDescription: z
    .string()
    .describe("Why you are navigating to this URL"),
});

const BrowserScreenshotInput = z.object({
  filename: z
    .string()
    .describe("Descriptive filename for screenshot (without extension)"),
  toolCallDescription: z
    .string()
    .describe("What evidence this screenshot captures"),
});

const BrowserSnapshotInput = z.object({
  toolCallDescription: z
    .string()
    .describe("Why you need to get the page snapshot"),
});

const BrowserClickInput = z.object({
  element: z
    .string()
    .describe(
      "Description of element to click, e.g., 'Submit button' or 'Login link'",
    ),
  ref: z
    .string()
    .optional()
    .describe(
      "Element reference from browser_snapshot (e.g., 'e5'). If provided, uses exact element reference for precise clicking.",
    ),
  toolCallDescription: z.string().describe("Why you are clicking this element"),
});

const BrowserFillInput = z.object({
  element: z
    .string()
    .describe(
      "Description of form field, e.g., 'Username field' or 'Search input'",
    ),
  ref: z
    .string()
    .optional()
    .describe(
      "Element reference from browser_snapshot (e.g., 'e3'). If provided, uses exact element reference for precise filling.",
    ),
  value: z.string().describe("Value to fill into the field"),
  toolCallDescription: z
    .string()
    .describe("Why you are filling this field with this value"),
});

const BrowserEvaluateInput = z.object({
  script: z.string().describe("JavaScript code to execute in browser"),
  toolCallDescription: z
    .string()
    .describe("What you are testing with this script"),
});

const BrowserConsoleInput = z.object({
  toolCallDescription: z
    .string()
    .describe("Why you need to check console messages"),
});

const BrowserGetCookiesInput = z.object({
  urls: z
    .array(z.string())
    .optional()
    .describe(
      "Optional list of URLs to get cookies for. If not provided, gets all cookies.",
    ),
  toolCallDescription: z
    .string()
    .describe("Why you need to extract cookies from the browser"),
});

// Mode-specific descriptions
const PENTEST_DESCRIPTIONS = {
  navigate:
    "Navigate the browser to a URL. Default for web pages, SPAs, and login flows; use computer_use only when browser_* tools are not enough.",

  screenshot:
    "Capture a screenshot of the current browser page for evidence. Saved to the evidence directory with the given filename.",

  click:
    "Click a page element by accessibility ref or description. Prefer browser_click over computer_use for web UI.",

  fill: "Fill a form input by accessibility ref or description. Prefer browser_fill over computer_use for web forms and credentials.",

  evaluate:
    "Execute JavaScript in the page context (e.g. check DOM state, storage, or XSS markers).",

  console: "Read browser console messages, JS errors, and CSP violations.",
};

const OPERATOR_DESCRIPTIONS = {
  navigate: `Navigate the browser to a URL to load and render a page.

Use this to load SPAs, JavaScript-heavy pages, or any page that requires full browser rendering.
The page will be fully loaded and JavaScript executed before returning.`,

  screenshot: `Take a screenshot of the current page for evidence/documentation.

Use this to document:
- Exposed admin panels or sensitive pages
- Interesting error pages or debug information
- Visual proof of discovered vulnerabilities
- Login pages and authentication flows`,

  click: `Click on an element in the page by describing it.

Use this to:
- Navigate through multi-step flows
- Expand collapsed menus or sections
- Click buttons, links, or interactive elements
- Submit forms

The element is identified by a natural language description.`,

  fill: `Fill a form field with a value.

Use this to:
- Enter credentials for authenticated reconnaissance
- Fill search boxes or input fields
- Enter test data into forms

The field is identified by a natural language description.`,

  evaluate: `Run JavaScript in the page and return the result. Use it for what the page will not show you otherwise: framework data that lists routes and API endpoints (window.__NEXT_DATA__, a router or store on the app root), client-side config and API base URLs, storage and tokens, and every link or form on the page.`,

  console: `Get console messages from the browser.

Use this to check for:
- Leaked API keys or secrets in console output
- Debug messages revealing internal URLs or endpoints
- Error messages exposing application structure
- Warnings about deprecated endpoints
- Network request failures revealing API patterns`,
};

export type BrowserToolMode = "pentest" | "operator" | "auth";

// Auth mode descriptions - focused on authentication flows
const AUTH_DESCRIPTIONS = {
  navigate: `Navigate the browser to a login page or auth endpoint.

Use this to load login forms, OAuth authorization pages, or SPA apps that require browser rendering.
The page will be fully loaded and JavaScript executed before returning.`,

  screenshot: `Take a screenshot of the current page for evidence of authentication state.

Use this to document:
- Successful login confirmation
- Error messages or failed auth attempts
- Multi-factor authentication prompts`,

  click: `Click on an element in the page by describing it.

Use this to:
- Submit login forms
- Click "Sign in" or "Login" buttons
- Navigate through OAuth consent flows
- Click "Remember me" checkboxes`,

  fill: `Fill a form field with a value.

Use this to:
- Enter username/email in login forms
- Enter password in password fields
- Fill OTP/verification codes (if provided)`,

  evaluate: `Execute JavaScript in the browser context to extract auth tokens.

CRITICAL for SPA authentication - use this to extract:
- localStorage tokens: localStorage.getItem('token')
- sessionStorage tokens: sessionStorage.getItem('access_token')
- Cookies: document.cookie
- Application state: window.__INITIAL_STATE__?.auth

Returns the result of the JavaScript execution.`,

  console: `Get console messages from the browser.

Use this to check for:
- Authentication errors logged to console
- Token validation messages
- API response logging`,
};

export function createBackendBrowserToolFactories(
  backend: BrowserBackend,
  {
    targetUrl,
    mode = "operator",
  }: { targetUrl: string; mode?: BrowserToolMode },
) {
  const descriptions =
    mode === "pentest"
      ? PENTEST_DESCRIPTIONS
      : mode === "auth"
        ? AUTH_DESCRIPTIONS
        : OPERATOR_DESCRIPTIONS;

  return {
    browser_navigate: () =>
      tool({
        description:
          descriptions.navigate + `\n\nTarget base URL: ${targetUrl}`,
        inputSchema: BrowserNavigateInput,
        execute: ({ url }): Promise<BrowserNavigateResult> =>
          backend.navigate(url),
      }),

    browser_screenshot: () =>
      tool({
        description: descriptions.screenshot,
        inputSchema: BrowserScreenshotInput,
        execute: ({ filename }): Promise<BrowserScreenshotResult> =>
          backend.screenshot({ filename }),
      }),

    browser_snapshot: () =>
      tool({
        description:
          "Get the accessibility tree of the current page with element refs (e.g. [ref=e5]). Call before browser_click or browser_fill for reliable targeting.",
        inputSchema: BrowserSnapshotInput,
        execute: (): Promise<BrowserSnapshotResult> => backend.snapshot(),
      }),

    browser_click: () =>
      tool({
        description:
          descriptions.click +
          " Pass ref from browser_snapshot when available.",
        inputSchema: BrowserClickInput,
        execute: ({ element, ref }): Promise<BrowserClickResult> =>
          backend.click({ element, ref }),
      }),

    browser_fill: () =>
      tool({
        description:
          descriptions.fill + " Pass ref from browser_snapshot when available.",
        inputSchema: BrowserFillInput,
        execute: ({ element, ref, value }): Promise<BrowserFillResult> =>
          backend.fill({ element, ref, value }),
      }),

    browser_evaluate: () =>
      tool({
        description: descriptions.evaluate,
        inputSchema: BrowserEvaluateInput,
        execute: ({ script }): Promise<BrowserEvaluateResult> =>
          backend.evaluate({ script }),
      }),

    browser_console: () =>
      tool({
        description: descriptions.console,
        inputSchema: BrowserConsoleInput,
        execute: (): Promise<BrowserConsoleResult> => backend.console(),
      }),

    browser_get_cookies: () =>
      tool({
        description:
          "Extract cookies from the browser context, including httpOnly session cookies, for reuse in http_request.",
        inputSchema: BrowserGetCookiesInput,
        execute: ({ urls }): Promise<BrowserCookiesResult> =>
          backend.getCookies({ urls }),
      }),
  };
}
