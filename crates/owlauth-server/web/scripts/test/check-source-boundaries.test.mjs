import assert from "node:assert/strict";
import test from "node:test";

import { checkSource } from "../check-source-boundaries.mjs";

test("keeps imports local, skips comments and allows generated documentation URLs", () => {
  assert.deepEqual(
    checkSource(
      "runtime/main.tsx",
      `
    /* import "../control"; */
    // window.localStorage and https://remote.example are only mentioned here.
    import type { paths } from "../generated/runtime-openapi";
    import "../shared/styles/theme.css";
    import "react";
    const text = "Using localStorage is unsupported";
    const base = /^\\/(?:[A-Za-z-]+\\/)*$/u;
  `,
    ),
    [],
  );
  assert.deepEqual(
    checkSource(
      "generated/control-openapi.ts",
      `
    /** @example https://control.example/console/ */
    export interface paths { "path": string }
  `,
    ),
    [],
  );
  assert.deepEqual(
    checkSource(
      "runtime/runtime.css",
      `
    /* @source "../control"; url(//remote.example); */
    @import "tailwindcss" source(none);
    @source ".";
    @source "../shared";
  `,
    ),
    [],
  );
});

test("checks imports and re-exports in every plane", () => {
  for (const [file, source] of [
    ["runtime/main.tsx", 'export type { path } from "../generated/control-openapi.ts";'],
    ["control/main.tsx", 'import "../generated/../runtime/main";'],
    ["shared/ui/Button.tsx", 'type paths = import("../../generated/runtime-openapi").paths;'],
    ["runtime/main.tsx", 'import "../generated/server-openapi";'],
    ["runtime/main.tsx", 'import "../control";'],
    ["control/control.css", '@source "../runtime";'],
    ["control/control.css", '@import "tailwindcss";'],
    ["shared/styles/theme.css", '@source ".";'],
    ["control/control.css", '@import /* local */ "../runtime/runtime.css";'],
    ["shared/ui/Button.tsx", 'import "@owlauth/client/internal";'],
    ["generated/control-openapi.ts", 'export type X = import("../runtime/client").Type;'],
    ["generated/control-openapi.ts", "export const runtime = 1;"],
    ["generated/server-openapi.ts", "export interface paths {}"],
    ["runtime/main.tsx", 'import("./path");'],
    ["runtime/main.tsx", 'import.meta.glob("../control/*.tsx");'],
  ])
    assert.notEqual(checkSource(file, source).length, 0, source);
});

test("checks HTML, code, workers, storage and style sinks regardless of identifier trivia", () => {
  for (const source of [
    "<span dangerouslySetInnerHTML={value} />",
    'node["innerHTML"] = value',
    "node.outerHTML",
    'node.insertAdjacentHTML("beforeend", value)',
    "new /* comment */ Function(value)",
    'globalThis["eval"](value)',
    "new Worker(value)",
    "new SharedWorker(value)",
    "navigator.serviceWorker",
    "window.localStorage",
    'window["sessionStorage"]',
    "window.indexedDB",
    "document.cookie = value",
    'document["cookie"] = value',
    'const { "caches": storage } = window',
    "<span style={value} />",
    '<span style={{ display: "none" }} />',
    '<span {...{ style: { display: "none" } }} />',
    'node?.style.setProperty("color", value)',
    'node["style"]["color"] = value',
    '<a href="//remote.example">Link</a>',
    "const value = `https://${host}`",
    'fetch("prefix https://remote.example")',
  ])
    assert.notEqual(checkSource("shared/ui/Button.tsx", source).length, 0, source);
  assert.match(
    checkSource("runtime/runtime.css", "x { background: url(//remote.example/img) }")[0],
    /remote URL/u,
  );
});

test("distinguishes number format options from DOM styles", () => {
  const file = "control/features/applications/ApplicationSessions.tsx";
  assert.deepEqual(checkSource(file, 'new Intl.NumberFormat(locale, { style: "unit", unit })'), []);
  assert.notEqual(checkSource(file, 'element.style = "unit"').length, 0);
});

test("allows only get/set of the locale preference in the Console storage module", () => {
  const file = "control/i18n/storage.ts";
  const read = 'window.localStorage.getItem("owlauth.console.locale")';
  const write = 'window.localStorage.setItem("owlauth.console.locale", locale)';
  assert.deepEqual(checkSource(file, `${read}; ${write};`), []);
  for (const elsewhere of ["runtime/App.tsx", "shared/i18n/locale.ts", "control/i18n/other.ts"])
    assert.notEqual(checkSource(elsewhere, `${read}; ${write};`).length, 0);
  for (const source of [
    'window.localStorage.getItem("other")',
    "window.localStorage.setItem(key, locale)",
    'window.localStorage.removeItem("owlauth.console.locale")',
    "window.localStorage.clear()",
    "const { localStorage: storage } = window",
    'window["localStorage"].getItem("owlauth.console.locale")',
    "window.sessionStorage",
    "window.indexedDB",
    "window.caches",
    "document.cookie",
  ])
    assert.notEqual(checkSource(file, source).length, 0, source);
});

test("allows only reviewed DocsLink destinations in localized anchor hrefs", () => {
  const file = "control/components/DocsLink.tsx";
  const en = "https://owlauth-docs.owlfoundry.org/guide/providers#google";
  const zh = "https://owlauth-docs.owlfoundry.org/zh/guide/providers#google";
  const anchor = `<DocsAnchor href={chinese ? "${zh}" : "${en}"}>Docs</DocsAnchor>`;
  assert.deepEqual(checkSource(file, anchor), []);
  assert.deepEqual(checkSource(file, anchor.replaceAll("#google", "#feishu-lark")), []);
  for (const source of [
    anchor.replace(zh, "https://other.example/guide/providers#google"),
    anchor.replace(zh, `${zh}?user=public`),
    anchor.replaceAll("DocsAnchor", "img"),
    `fetch("${en}")`,
    `<DocsAnchor href="${en}" />`,
  ])
    assert.match(checkSource(file, source)[0], /remote URL/u, source);
  assert.notEqual(checkSource("runtime/main.tsx", anchor).length, 0);
  assert.notEqual(
    checkSource("runtime/main.tsx", 'import "../control/components/DocsLink";').length,
    0,
  );
});

test("allows reviewed examples only as form placeholders, never as request destinations", () => {
  const file = "control/features/webhooks/WebhookEndpointDetail.tsx";
  const url = "https://api.example.com/webhooks/owlauth";
  assert.deepEqual(checkSource(file, `<Input placeholder="${url}" />`), []);
  assert.match(checkSource(file, `fetch("${url}")`)[0], /remote URL/u);
  assert.match(
    checkSource(file, `<Input placeholder="https://other.example/webhooks/owlauth" />`)[0],
    /remote URL/u,
  );
});
