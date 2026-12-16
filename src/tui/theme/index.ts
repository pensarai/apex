/**
 * Theme Module
 *
 * Centralized theming for TUI components.
 * Re-exports the theme system API and legacy colors for backwards compatibility.
 */

export { resolveThemeColors, ThemeProvider, useTheme } from "./context";
export { detectTerminalMode } from "./detect-mode";
export { getAllThemeNames, getTheme } from "./registry";

// ── Built-in themes + terminal mode detection ───────────────
export { registerBuiltinThemes } from "./themes";
// ── New theme system API ────────────────────────────────────
export type {
  ColorMode,
  ThemeColors,
  ThemeColorsInput,
  ThemeColorValue,
  ThemeDefinition,
} from "./types";
