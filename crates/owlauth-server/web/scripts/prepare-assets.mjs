import { createHash } from "node:crypto";
import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PLANES = ["runtime", "control"];
const MIME = new Map([
  [".css", "text/css; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".json", "application/json"],
  [".svg", "image/svg+xml"],
  [".png", "image/png"],
  [".webp", "image/webp"],
  [".woff2", "font/woff2"],
]);
const TEXT_EXTENSIONS = new Set([".css", ".js", ".json", ".svg"]);
const FORBIDDEN_JAVASCRIPT = [
  ["inline data program", /(?:text|application)\/javascript\s*;\s*base64/iu],
  ["string-to-code API", /\b(?:eval|Function)\s*\(/u],
  ["worker API", /\b(?:SharedWorker|Worker)\s*\(|serviceWorker\s*\.\s*register/u],
  ["remote module import", /\bimport\s*\(\s*["'](?:https?:)?\/\//iu],
  ["remote executable element", /<(?:script|link)\b[^>]*(?:src|href)\s*=\s*["'](?:https?:)?\/\//iu],
  ["inline event handler", /\bon[a-z]+\s*=\s*["']/iu],
];

function invariant(condition, message) {
  if (!condition) throw new Error(message);
}

function canonicalRelativeFile(value, description) {
  invariant(
    typeof value === "string" && value.length > 0,
    `${description} must be a non-empty string`,
  );
  invariant(!value.includes("\\"), `${description} contains a backslash: ${value}`);
  invariant(!value.includes("%"), `${description} contains encoded or ambiguous bytes: ${value}`);
  invariant(!/[?#]/u.test(value), `${description} contains a query or fragment: ${value}`);
  invariant(!/^(?:[a-z][a-z\d+.-]*:|\/|\\)/iu.test(value), `${description} is absolute: ${value}`);
  invariant(!value.includes("//"), `${description} has an empty segment: ${value}`);
  const segments = value.split("/");
  invariant(
    segments.every((segment) => segment !== "" && segment !== "." && segment !== ".."),
    `${description} is not canonical: ${value}`,
  );
  invariant(path.posix.normalize(value) === value, `${description} is not normalized: ${value}`);
  return value;
}

async function listFiles(directory, prefix = "") {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = [];
  for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name, "en"))) {
    const relative = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isSymbolicLink())
      throw new Error(`Asset output contains a symbolic link: ${relative}`);
    if (entry.isDirectory())
      files.push(...(await listFiles(path.join(directory, entry.name), relative)));
    else if (entry.isFile()) files.push(relative);
    else throw new Error(`Asset output contains an unsupported filesystem entry: ${relative}`);
  }
  return files;
}

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function collectClosure(manifest, plane) {
  invariant(
    typeof manifest === "object" && manifest !== null && !Array.isArray(manifest),
    `${plane} Vite manifest must be an object`,
  );
  const records = new Map(Object.entries(manifest));
  const entries = [];
  for (const [key, record] of records) {
    invariant(
      record !== null && typeof record === "object" && !Array.isArray(record),
      `${plane} invalid manifest record: ${key}`,
    );
    invariant(
      record.isEntry === undefined || typeof record.isEntry === "boolean",
      `${plane} invalid isEntry flag: ${key}`,
    );
    invariant(
      record.isDynamicEntry === undefined || record.isDynamicEntry === false,
      `${plane} dynamic imports are not admitted: ${key}`,
    );
    for (const field of ["css", "assets", "imports", "dynamicImports"]) {
      invariant(
        record[field] === undefined ||
          (Array.isArray(record[field]) &&
            record[field].every((value) => typeof value === "string" && value.length > 0)),
        `${plane} invalid manifest ${field}: ${key}`,
      );
    }
    invariant(!record.dynamicImports?.length, `${plane} dynamic imports are not admitted: ${key}`);
    if (record.isEntry) entries.push(key);
  }

  const entryKey = `src/${plane}/main.tsx`;
  invariant(
    entries.length === 1 && entries[0] === entryKey,
    `${plane} Vite manifest must contain exactly one entry at ${entryKey}`,
  );

  const active = new Set();
  const visited = new Set();
  const files = new Set();
  const scripts = new Set();
  const stylesheets = new Set();

  function ownedFile(value) {
    const file = canonicalRelativeFile(value, `${plane} emitted file`);
    const prefix = `assets/${plane}-`;
    invariant(
      file.startsWith(prefix),
      `${plane} manifest names a cross-plane or unowned file: ${file}`,
    );
    invariant(!file.endsWith(".map"), `Source map is forbidden: ${file}`);
    invariant(
      /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9]+$/u.test(file.slice(prefix.length)),
      `Asset is not fingerprinted: ${file}`,
    );
    return file;
  }

  function visit(key) {
    invariant(!active.has(key), `${plane} manifest contains a cyclic import: ${key}`);
    if (visited.has(key)) return;
    const record = records.get(key);
    invariant(record !== undefined, `${plane} manifest references a missing record: ${key}`);
    active.add(key);

    const file = ownedFile(record.file);
    invariant(file.endsWith(".js"), `${plane} manifest chunk is not JavaScript: ${file}`);
    invariant(!scripts.has(file), `${plane} manifest contains a duplicate chunk file: ${file}`);
    files.add(file);
    scripts.add(file);

    for (const css of record.css ?? []) {
      const cssFile = ownedFile(css);
      invariant(cssFile.endsWith(".css"), `${plane} manifest stylesheet is not CSS: ${cssFile}`);
      files.add(cssFile);
      stylesheets.add(cssFile);
    }
    for (const asset of record.assets ?? []) {
      const assetFile = ownedFile(asset);
      invariant(
        !assetFile.endsWith(".js"),
        `${plane} JavaScript must be declared as a chunk: ${assetFile}`,
      );
      files.add(assetFile);
    }
    for (const imported of record.imports ?? []) visit(imported);
    active.delete(key);
    visited.add(key);
  }

  visit(entryKey);
  // Vite emits metadata-only records for CSS assets already reached through a chunk.
  for (const [key, record] of records) {
    if (visited.has(key)) continue;
    const file = ownedFile(record.file);
    invariant(
      files.has(file) &&
        !file.endsWith(".js") &&
        !record.imports?.length &&
        !record.css?.length &&
        !record.assets?.length,
      `${plane} manifest contains an unreachable record: ${key}`,
    );
  }
  return {
    entry: records.get(entryKey).file,
    files: [...files].sort(),
    scripts: [...scripts],
    stylesheets: [...stylesheets],
  };
}

function validateFileContent(relative, bytes) {
  const extension = path.posix.extname(relative);
  const mime = MIME.get(extension);
  invariant(mime !== undefined, `No reviewed MIME mapping for ${relative}`);
  if (TEXT_EXTENSIONS.has(extension)) {
    const text = bytes.toString("utf8");
    invariant(
      Buffer.from(text, "utf8").equals(bytes),
      `Text asset is not valid UTF-8: ${relative}`,
    );
    invariant(!text.includes("\u0000"), `Text asset contains NUL: ${relative}`);
    invariant(
      !/(?:sourceMappingURL|sourceURL)\s*=/u.test(text),
      `Source map is forbidden: ${relative}`,
    );
    if (extension === ".js") {
      for (const [description, pattern] of FORBIDDEN_JAVASCRIPT) {
        invariant(!pattern.test(text), `${relative} contains forbidden ${description}`);
      }
    }
    if (extension === ".svg") {
      invariant(
        !/<(?:script|foreignObject)\b/iu.test(text),
        `${relative} contains executable SVG markup`,
      );
      invariant(
        !/(?:href|src)\s*=\s*["'](?:https?:)?\/\//iu.test(text),
        `${relative} contains a remote SVG reference`,
      );
    }
  }
  return mime;
}

export async function preparePlane(plane, root = path.join(packageRoot, "dist", plane)) {
  invariant(PLANES.includes(plane), `Unknown plane: ${plane}`);
  const rootInfo = await stat(root).catch(() => null);
  invariant(rootInfo?.isDirectory() === true, `Missing ${plane} Vite output at ${root}`);
  const viteManifestPath = path.join(root, ".vite", "manifest.json");
  const manifest = JSON.parse(await readFile(viteManifestPath, "utf8"));
  const closure = collectClosure(manifest, plane);

  const before = await listFiles(root);
  const authored = before.filter(
    (file) => file !== ".vite/manifest.json" && file !== "server-manifest.json",
  );
  invariant(new Set(authored).size === authored.length, `${plane} output contains duplicate paths`);
  invariant(
    authored.length === closure.files.length &&
      authored.every((file) => closure.files.includes(file)),
    `${plane} output contains a missing or unlisted file (manifest: ${closure.files.join(", ")}; output: ${authored.join(", ")})`,
  );

  const normalizedFiles = [];
  for (const relative of closure.files) {
    const absolute = path.join(root, ...relative.split("/"));
    const bytes = await readFile(absolute);
    const mime = validateFileContent(relative, bytes);
    normalizedFiles.push({
      path: relative,
      mime,
      bytes: bytes.length,
      sha256: sha256(bytes),
    });
  }

  const digest = createHash("sha256");
  for (const file of normalizedFiles) digest.update(`${file.path}\0${file.sha256}\n`, "utf8");
  const normalized = {
    schemaVersion: 1,
    plane,
    entry: canonicalRelativeFile(closure.entry, `${plane} entry`),
    scripts: closure.scripts,
    stylesheets: closure.stylesheets,
    assetSetSha256: digest.digest("hex"),
    files: normalizedFiles,
  };
  await writeFile(
    path.join(root, "server-manifest.json"),
    `${JSON.stringify(normalized, null, 2)}\n`,
    "utf8",
  );

  const expected = new Set([".vite/manifest.json", "server-manifest.json"]);
  for (const file of normalizedFiles) expected.add(file.path);
  const after = await listFiles(root);
  invariant(
    after.length === expected.size && after.every((file) => expected.has(file)),
    `${plane} prepared output contains an unexpected file`,
  );
  return normalized;
}

async function main() {
  const manifests = [];
  for (const plane of PLANES) manifests.push(await preparePlane(plane));
  const outputPaths = new Set(
    manifests.flatMap((manifest) => manifest.files.map((file) => file.path)),
  );
  const outputCount = manifests.reduce((total, manifest) => total + manifest.files.length, 0);
  invariant(outputPaths.size === outputCount, "Runtime and Control emitted paths overlap");
  console.log(
    manifests
      .map(
        (manifest) =>
          `${manifest.plane}: ${manifest.files.length} files (${manifest.assetSetSha256})`,
      )
      .join("\n"),
  );
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  await main();
}
