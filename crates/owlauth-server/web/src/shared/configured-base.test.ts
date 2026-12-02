import { assertSameOriginPlaneUrl, readConfiguredBase } from "./configured-base";

function withBase(content?: string): Document {
  const doc = document.implementation.createHTMLDocument();
  if (content !== undefined) {
    const meta = doc.createElement("meta");
    meta.name = "owlauth-runtime-base";
    meta.content = content;
    doc.head.append(meta);
  }
  return doc;
}

describe("configured plane bases", () => {
  it.each(["/", "/auth/runtime/"])("reads canonical metadata %s", (value) => {
    expect(readConfiguredBase("runtime", withBase(value))).toBe(value);
    expect(() => readConfiguredBase("control", withBase(value))).toThrow(
      /invalid configured control base/u,
    );
  });

  it.each([
    undefined,
    "https://other.example/",
    "//other.example/",
    "/runtime//nested/",
    "/runtime/../control/",
    "/runtime/./",
    "/runtime%2Fcontrol/",
    "/runtime",
    "/runtime/\n",
  ])("rejects unsafe configured metadata: %s", (value) => {
    expect(() => readConfiguredBase("runtime", withBase(value))).toThrow(
      /invalid configured runtime base/u,
    );
  });

  it("preserves permitted absolute and relative request URLs", () => {
    const href = `${window.location.origin}/runtime/v1/status?detail=1`;
    expect(assertSameOriginPlaneUrl(href, "/runtime/").href).toBe(href);
    expect(assertSameOriginPlaneUrl("/runtime/v1/status", "/runtime/").pathname).toBe(
      "/runtime/v1/status",
    );
  });

  it.each([
    "/runtime-other/v1",
    "/runtime/../control/",
    "/runtime/%2e%2e/control/",
    "/runtime/%2fadmin",
    "/runtime/%5cadmin",
    "https://example.invalid/runtime/v1",
    "//other.example/runtime/v1",
  ])("rejects URLs outside the unambiguous plane: %s", (value) => {
    expect(() => assertSameOriginPlaneUrl(value, "/runtime/")).toThrow(
      /outside the configured plane base/u,
    );
  });

  it("rejects credentials and noncanonical base arguments", () => {
    const url = new URL("/runtime/v1", window.location.origin);
    url.username = "operator";
    expect(() => assertSameOriginPlaneUrl(url.href, "/runtime/")).toThrow(TypeError);
    expect(() => assertSameOriginPlaneUrl("/runtime-other/v1", "/runtime")).toThrow(TypeError);
  });
});
