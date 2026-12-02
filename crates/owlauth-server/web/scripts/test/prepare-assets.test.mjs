import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { preparePlane } from "../prepare-assets.mjs";

async function fixture({
  manifestFile = "assets/runtime-abcdefgh.js",
  source = "export const ready=true;",
  extra,
} = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), "owlauth-web-assets-"));
  await mkdir(path.join(root, ".vite"), { recursive: true });
  await mkdir(path.join(root, "assets"), { recursive: true });
  const manifest = {
    "src/runtime/main.tsx": {
      file: manifestFile,
      name: "main",
      src: "src/runtime/main.tsx",
      isEntry: true,
    },
  };
  await writeFile(path.join(root, ".vite", "manifest.json"), JSON.stringify(manifest));
  if (!manifestFile.includes("..") && !manifestFile.includes("\\") && !manifestFile.includes("%")) {
    await writeFile(path.join(root, manifestFile), source);
  }
  if (extra !== undefined)
    await writeFile(path.join(root, "assets", "runtime-extra1234.js"), extra);
  return root;
}

test("normalizes a closed plane manifest without owning compression representations", async () => {
  const first = await fixture();
  const second = await fixture();
  try {
    const firstManifest = await preparePlane("runtime", first);
    const secondManifest = await preparePlane("runtime", second);
    assert.deepEqual(firstManifest, secondManifest);
    assert.deepEqual(
      await readFile(path.join(first, "assets/runtime-abcdefgh.js")),
      await readFile(path.join(second, "assets/runtime-abcdefgh.js")),
    );
    assert.equal(firstManifest.schemaVersion, 1);
    assert.equal(firstManifest.files[0].mime, "text/javascript; charset=utf-8");
    assert.equal("representations" in firstManifest.files[0], false);
  } finally {
    await Promise.all([
      rm(first, { recursive: true, force: true }),
      rm(second, { recursive: true, force: true }),
    ]);
  }
});

test("rejects traversal and encoded path forms", async (context) => {
  for (const manifestFile of [
    "../runtime-abcdefgh.js",
    "assets\\runtime-abcdefgh.js",
    "assets/runtime-%2fabcdefgh.js",
  ]) {
    await context.test(manifestFile, async () => {
      const root = await fixture({ manifestFile });
      try {
        await assert.rejects(
          preparePlane("runtime", root),
          /(?:canonical|backslash|encoded|absolute)/u,
        );
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    });
  }
});

test("rejects output that is not in the manifest closure", async () => {
  const root = await fixture({ extra: "export const unlisted=true;" });
  try {
    await assert.rejects(preparePlane("runtime", root), /missing or unlisted file/u);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("rejects worker and evaluated-code output", async (context) => {
  for (const source of [
    "navigator.serviceWorker.register('/sw.js')",
    "const run=eval('1')",
    "new Worker('/worker.js')",
  ]) {
    await context.test(source, async () => {
      const root = await fixture({ source });
      try {
        await assert.rejects(
          preparePlane("runtime", root),
          /forbidden (?:worker API|string-to-code API)/u,
        );
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    });
  }
});

test("rejects cross-plane emitted names", async () => {
  const root = await fixture({ manifestFile: "assets/control-abcdefgh.js" });
  try {
    await assert.rejects(preparePlane("runtime", root), /cross-plane or unowned/u);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

async function amend(root, mutate, emitted = {}) {
  const target = path.join(root, ".vite", "manifest.json");
  const manifest = JSON.parse(await readFile(target, "utf8"));
  mutate(manifest, manifest["src/runtime/main.tsx"]);
  await writeFile(target, JSON.stringify(manifest));
  for (const [file, bytes] of Object.entries(emitted))
    await writeFile(path.join(root, file), bytes);
}

const font = "assets/runtime-woffabcd.woff2";
const css = "assets/runtime-styles12.css";
const chunk = "assets/runtime-chunk-abcdefgh.js";

test("deduplicates CSS, binary assets, metadata records, and convergent static imports", async (context) => {
  const root = await fixture();
  context.after(() => rm(root, { recursive: true, force: true }));
  await amend(
    root,
    (manifest, entry) => {
      entry.css = [css];
      entry.assets = [font, font, css];
      entry.imports = ["_chunk.js", "_chunk.js"];
      manifest["_chunk.js"] = { file: chunk, css: [css], assets: [font] };
      manifest["../../../node_modules/font/files/latin.woff2"] = {
        file: font,
        src: "../../../node_modules/font/files/latin.woff2",
      };
      manifest["src/runtime/runtime.css"] = { file: css, src: "src/runtime/runtime.css" };
    },
    {
      [font]: Buffer.from([119, 79, 70, 50]),
      [css]: "@font-face{src:url(./runtime-woffabcd.woff2)}",
      [chunk]: "export {}",
    },
  );
  const result = await preparePlane("runtime", root);
  assert.deepEqual(result.scripts, ["assets/runtime-abcdefgh.js", chunk]);
  assert.deepEqual(result.stylesheets, [css]);
  assert.deepEqual(
    result.files.map(({ path }) => path),
    ["assets/runtime-abcdefgh.js", chunk, css, font],
  );
  assert.equal(result.files.find(({ path }) => path === font).mime, "font/woff2");
});

test("rejects malformed manifests and records that cannot extend the static closure", async (context) => {
  const cases = [
    [
      "bad list",
      (_, entry) => {
        entry.assets = "abc";
      },
      /invalid manifest assets/u,
    ],
    [
      "bad item",
      (_, entry) => {
        entry.imports = [null];
      },
      /invalid manifest imports/u,
    ],
    [
      "dynamic list",
      (_, entry) => {
        entry.dynamicImports = ["dynamic.js"];
      },
      /dynamic imports/u,
    ],
    [
      "dynamic flag",
      (manifest) => {
        manifest["dynamic.js"] = { file: chunk, isDynamicEntry: true };
      },
      /dynamic imports/u,
    ],
    [
      "second entry",
      (manifest) => {
        manifest["fake.tsx"] = { file: chunk, isEntry: true };
      },
      /exactly one entry/u,
    ],
    [
      "missing import",
      (_, entry) => {
        entry.imports = ["constructor"];
      },
      /missing record/u,
    ],
    [
      "cycle",
      (manifest, entry) => {
        entry.imports = ["_chunk.js"];
        manifest["_chunk.js"] = { file: chunk, imports: ["src/runtime/main.tsx"] };
      },
      /cyclic import/u,
    ],
    [
      "duplicate chunk paths",
      (manifest, entry) => {
        entry.imports = ["_first.js", "_second.js"];
        manifest["_first.js"] = { file: chunk };
        manifest["_second.js"] = { file: chunk };
      },
      /duplicate chunk file/u,
    ],
    [
      "orphan font",
      (manifest) => {
        manifest["font.woff2"] = { file: font };
      },
      /unreachable record/u,
    ],
    [
      "non-leaf asset",
      (manifest, entry) => {
        entry.assets = [font];
        manifest["font.woff2"] = { file: font, imports: ["src/runtime/main.tsx"] };
      },
      /unreachable record/u,
    ],
    [
      "forged import to font",
      (manifest, entry) => {
        entry.imports = ["font.woff2"];
        manifest["font.woff2"] = { file: font };
      },
      /chunk is not JavaScript/u,
    ],
    [
      "cross-plane asset",
      (_, entry) => {
        entry.assets = ["assets/control-12345678.woff2"];
      },
      /cross-plane/u,
    ],
    [
      "non-fingerprinted asset",
      (_, entry) => {
        entry.assets = ["assets/runtime-x.woff2"];
      },
      /not fingerprinted/u,
    ],
    [
      "nested fingerprint",
      (_, entry) => {
        entry.assets = ["assets/runtime-foo/a-12345678.woff2"];
      },
      /not fingerprinted/u,
    ],
    [
      "map asset",
      (_, entry) => {
        entry.assets = ["assets/runtime-12345678.map"];
      },
      /Source map/u,
    ],
    [
      "mistyped stylesheet",
      (_, entry) => {
        entry.css = [font];
      },
      /stylesheet is not CSS/u,
    ],
  ];
  for (const [name, mutate, pattern] of cases) {
    await context.test(name, async (subtest) => {
      const root = await fixture();
      subtest.after(() => rm(root, { recursive: true, force: true }));
      await amend(root, mutate);
      await assert.rejects(preparePlane("runtime", root), pattern);
    });
  }
});

test("rejects embedded CSS sourcemaps and executable or remote SVG", async (context) => {
  for (const [asset, value, pattern] of [
    [css, "/*# sourceMappingURL=test.map */", /Source map/u],
    ["assets/runtime-vector12.svg", "<svg><foreignObject/></svg>", /executable SVG/u],
    [
      "assets/runtime-vector12.svg",
      '<svg><use href="//remote.example/icon"/></svg>',
      /remote SVG/u,
    ],
  ]) {
    await context.test(value, async (subtest) => {
      const root = await fixture();
      subtest.after(() => rm(root, { recursive: true, force: true }));
      await amend(
        root,
        (_, entry) => {
          entry.assets = [asset];
        },
        { [asset]: value },
      );
      await assert.rejects(preparePlane("runtime", root), pattern);
    });
  }
});
