export type Env = Record<string, string | undefined>;

export function isOtelSdkDisabled(env: Env): boolean {
  return env.OTEL_SDK_DISABLED === "true";
}

/**
 * Resolve the trace export URL: the signal-specific endpoint wins verbatim;
 * otherwise the generic endpoint gets `v1/traces` appended. Mirrors the
 * OTel spec (and the exporter's own env handling) so the enabled-check and
 * the exporter agree. Returns null when nothing is configured.
 */
export function resolveTracesEndpoint(env: Env): string | null {
  const specific = env.OTEL_EXPORTER_OTLP_TRACES_ENDPOINT?.trim();
  if (specific) return specific;
  const generic = env.OTEL_EXPORTER_OTLP_ENDPOINT?.trim();
  if (!generic) return null;
  return `${generic.endsWith("/") ? generic : `${generic}/`}v1/traces`;
}
