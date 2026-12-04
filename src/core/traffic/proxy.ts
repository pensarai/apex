import { readFileSync } from "node:fs";
import type { TrafficConfig } from "./types";

export function validateTrafficProxy(
  proxy: NonNullable<TrafficConfig["proxy"]>,
): string {
  const url = new URL(proxy.url);
  if (
    !/^https?:$/.test(url.protocol) ||
    url.username ||
    url.password ||
    (url.pathname !== "/" && url.pathname !== "") ||
    url.search ||
    url.hash
  )
    throw new Error(
      "Traffic proxy must be an HTTP(S) listener URL without credentials, path, query or fragment",
    );
  return url.toString();
}

export function trafficCommandEnv(
  config: TrafficConfig | undefined,
): Record<string, string> {
  if (!config?.enabled || !config.proxy?.commands) return {};
  const proxy = validateTrafficProxy(config.proxy);
  return {
    HTTP_PROXY: proxy,
    HTTPS_PROXY: proxy,
    http_proxy: proxy,
    https_proxy: proxy,
    NO_PROXY: "",
    no_proxy: "",
    ...(config.proxy.caFile
      ? {
          SSL_CERT_FILE: config.proxy.caFile,
          CURL_CA_BUNDLE: config.proxy.caFile,
          REQUESTS_CA_BUNDLE: config.proxy.caFile,
          NODE_EXTRA_CA_CERTS: config.proxy.caFile,
        }
      : {}),
  };
}

export function trafficFetchOptions(config: TrafficConfig | undefined) {
  if (!config?.enabled || !config.proxy) return {};
  if (typeof Bun === "undefined")
    throw new Error("Target proxy dispatch requires the Bun runtime");
  const proxy = validateTrafficProxy(config.proxy);
  return {
    proxy,
    ...(config.proxy.caFile
      ? { tls: { ca: readFileSync(config.proxy.caFile, "utf8") } }
      : {}),
  };
}
