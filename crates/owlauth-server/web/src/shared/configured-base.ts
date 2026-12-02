export type Plane = "runtime" | "control";

function isCanonicalBase(value: string): boolean {
  return (
    /^\/(?:[A-Za-z0-9._~-]+\/)*$/u.test(value) &&
    !value.split("/").some((segment) => segment === "." || segment === "..")
  );
}

/** Reads a server-authored, non-secret base path without deriving it from browser routing. */
export function readConfiguredBase(plane: Plane, documentRoot: Document = document): string {
  const value = documentRoot.querySelector<HTMLMetaElement>(
    `meta[name="owlauth-${plane}-base"]`,
  )?.content;
  if (value === undefined || !isCanonicalBase(value)) {
    throw new Error(`Missing or invalid configured ${plane} base path`);
  }
  return value;
}

export function assertSameOriginPlaneUrl(value: string, basePath: string): URL {
  const origin = window.location.origin;
  const url = new URL(value, origin);
  if (
    !isCanonicalBase(basePath) ||
    url.origin !== origin ||
    url.username !== "" ||
    url.password !== "" ||
    !url.pathname.startsWith(basePath) ||
    /%(?:2f|5c)/iu.test(url.pathname)
  ) {
    throw new TypeError("Request URL is outside the configured plane base");
  }
  return url;
}
