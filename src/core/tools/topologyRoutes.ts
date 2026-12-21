const HOST = /[a-z][a-z0-9+.-]*:\/\/[^\s/"'`)]+/gi;
const PATH =
  /(?<![\w.~%/-])\/[A-Za-z][\w.~-]*(?:\/(?::[A-Za-z_][\w-]*|[\w.~{}<>*%-]+))*(?<![.-])/g;
const PARAM = /^[:{<[*]|^\d+$|^[0-9a-f-]{16,}$/i;
const FILE = /\.[a-z0-9]{1,5}$/i;

/** The resource a route reaches: its path up to the first parameter, e.g. `PUT /api/Cards/:id` → `/api/Cards`. Undefined for a bare namespace or a static file. */
export function routeResource(route: string): string | undefined {
  const key: string[] = [];
  for (const segment of route.split(/[?#]/)[0].split("/").slice(1)) {
    if (!segment || PARAM.test(segment)) break;
    key.push(segment);
  }
  if (key.length < 2 || FILE.test(key.at(-1) ?? "")) return undefined;
  return `/${key.join("/")}`;
}

/** Every resource the text names a route to. */
export function resourcesIn(text: string): Set<string> {
  const resources = new Set<string>();
  for (const [path] of text.replace(HOST, " ").matchAll(PATH)) {
    const resource = routeResource(path.replace(/[.:-]+$/, ""));
    if (resource) resources.add(resource);
  }
  return resources;
}

const parentNamespace = (resource: string) => {
  const segments = resource.split("/").slice(1);
  return `/${segments.slice(0, -1).join("/")}`;
};

const withoutPrefixes = (resources: Iterable<string>): string[] => {
  const list = [...new Set(resources)].sort();
  return list.filter(
    (resource) => !list.some((other) => other.startsWith(`${resource}/`)),
  );
};

/**
 * Resources named in `mentioned` that a route-listing threat leaves out: sharing
 * a parent path with its routes, neither among its routes nor named in its scenario.
 */
export function routesLeftOff(
  threat: Record<string, unknown>,
  mentioned: ReadonlySet<string>,
): string[] {
  const routes = Array.isArray(threat.routes) ? threat.routes.map(String) : [];
  const covered = resourcesIn(routes.join("\n"));
  const namespaces = new Set([...covered].map(parentNamespace));
  const explained = resourcesIn(String(threat.scenario ?? ""));
  return withoutPrefixes(mentioned).filter(
    (resource) =>
      namespaces.has(parentNamespace(resource)) &&
      !covered.has(resource) &&
      !explained.has(resource),
  );
}

/** Resources a threat names when it lists no routes: two or more mean the pentest would plan one objective for several resources. */
export function routesUnlisted(threat: Record<string, unknown>): string[] {
  if (Array.isArray(threat.routes) && threat.routes.length) return [];
  const text = [
    threat.entryPoint,
    threat.scenario,
    ...(Array.isArray(threat.attackSteps) ? threat.attackSteps : []),
  ]
    .filter((value): value is string => typeof value === "string" && !!value)
    .join("\n");
  const named = withoutPrefixes(resourcesIn(text));
  return named.length > 1 ? named : [];
}
