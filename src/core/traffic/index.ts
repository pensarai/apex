export type { BrowserTrafficOptions } from "./browser";
export { createBrowserCapture } from "./browser";
export { parseTrafficFlags } from "./flags";
export { TrafficStore } from "./store";
export type {
  TrafficBackend,
  TrafficConfig,
  TrafficHeaders,
  TrafficInput,
  TrafficQuery,
  TrafficRead,
  TrafficRecord,
  TrafficReplay,
} from "./types";
export { TRAFFIC_LIMITS, TrafficConfigSchema } from "./types";
