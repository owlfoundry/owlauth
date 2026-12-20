import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript";

const sourceRoot = fileURLToPath(new URL("../src/", import.meta.url));
const planes = new Set(["runtime", "control"]);
const forbiddenNames = new Map([
  ...["dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML"].map((name) => [
    name,
    "raw HTML sink",
  ]),
  ...["eval", "Function"].map((name) => [name, "string-to-code API"]),
  ...["Worker", "SharedWorker", "serviceWorker"].map((name) => [name, "worker API"]),
  ...["localStorage", "sessionStorage", "indexedDB", "caches"].map((name) => [
    name,
    "browser persistence",
  ]),
]);
const remoteUrl = /https?:\/\/|(?:^|[\s(=])\/\/[\w\p{L}.[%-]/iu;

const docsUrl =
  /^https:\/\/owlauth-docs\.owlfoundry\.org\/(?:zh\/)?guide\/(?:providers#(?:google|github|feishu-lark|custom-oidc)|web-surfaces|sdks|building-saas|security)$/u;

function isConsoleLocaleStorage(relative, name) {
  if (
    relative !== "control/i18n/storage.ts" ||
    !ts.isIdentifier(name) ||
    name.text !== "localStorage"
  )
    return false;
  const access = name.parent;
  if (
    !ts.isPropertyAccessExpression(access) ||
    access.name !== name ||
    !ts.isIdentifier(access.expression) ||
    access.expression.text !== "window"
  )
    return false;
  const method = access.parent;
  if (!ts.isPropertyAccessExpression(method) || method.expression !== access) return false;
  const call = method.parent;
  if (!ts.isCallExpression(call) || call.expression !== method) return false;
  const [key] = call.arguments;
  return (
    key !== undefined &&
    ts.isStringLiteral(key) &&
    key.text === "owlauth.console.locale" &&
    ((method.name.text === "getItem" && call.arguments.length === 1) ||
      (method.name.text === "setItem" && call.arguments.length === 2))
  );
}

function isIntlNumberStyle(node) {
  if (!ts.isPropertyAssignment(node) || !ts.isStringLiteral(node.initializer)) return false;
  const options = node.parent;
  const call = options.parent;
  if (!ts.isObjectLiteralExpression(options) || !ts.isNewExpression(call)) return false;
  const ctor = call.expression;
  return (
    call.arguments?.[1] === options &&
    ts.isPropertyAccessExpression(ctor) &&
    ts.isIdentifier(ctor.expression) &&
    ctor.expression.text === "Intl" &&
    ctor.name.text === "NumberFormat"
  );
}

function isDocsAnchorUrl(relative, node) {
  if (
    relative !== "control/components/DocsLink.tsx" ||
    !ts.isStringLiteral(node) ||
    !docsUrl.test(node.text)
  )
    return false;
  // Only literal branches of the localized href, never remote fetch or computed destinations.
  const conditional = node.parent;
  if (
    !ts.isConditionalExpression(conditional) ||
    (node !== conditional.whenTrue && node !== conditional.whenFalse)
  )
    return false;
  const expression = conditional.parent;
  if (!ts.isJsxExpression(expression)) return false;
  const attribute = expression.parent;
  if (
    !ts.isJsxAttribute(attribute) ||
    !ts.isIdentifier(attribute.name) ||
    attribute.name.text !== "href"
  )
    return false;
  const opening = attribute.parent.parent;
  return (
    (ts.isJsxOpeningElement(opening) || ts.isJsxSelfClosingElement(opening)) &&
    ts.isIdentifier(opening.tagName) &&
    opening.tagName.text === "DocsAnchor"
  );
}

function isExamplePlaceholder(relative, node) {
  if (!ts.isStringLiteral(node)) return false;
  const file = new Map([
    [
      "control/features/applications/ConfigurationFields.tsx",
      new Set([
        "https://app.example.com",
        "http://localhost:3000",
        "https://app.example.com/auth/callback",
      ]),
    ],
    [
      "control/features/webhooks/WebhookEndpointDetail.tsx",
      new Set(["https://api.example.com/webhooks/owlauth"]),
    ],
  ]);
  if (!file.get(relative)?.has(node.text)) return false;
  let parent = node.parent;
  if (ts.isArrayLiteralExpression(parent)) parent = parent.parent;
  if (ts.isJsxExpression(parent)) parent = parent.parent;
  if (!ts.isJsxAttribute(parent) || !ts.isIdentifier(parent.name)) return false;
  const opening = parent.parent.parent;
  if (!ts.isJsxSelfClosingElement(opening) || !ts.isIdentifier(opening.tagName)) return false;
  return (
    (parent.name.text === "placeholder" && opening.tagName.text === "Input") ||
    (parent.name.text === "placeholders" && opening.tagName.text === "StringListField")
  );
}

async function walk(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(
    entries.map((entry) => {
      const target = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`Hosted-web source symlink: ${target}`);
      return entry.isDirectory() ? walk(target) : [target];
    }),
  );
  return nested.flat();
}

function isPlaneContract(relative, plane) {
  return new RegExp(`^generated/${plane}-openapi(?:\\.[cm]?[jt]s)?$`, "u").test(relative);
}

export function checkSource(relative, source) {
  const owner = relative.split("/", 1)[0];
  const violations = [];
  const fail = (reason) => violations.push(`${relative}: ${reason}`);

  function checkImport(specifier) {
    if (specifier === "@owlauth/client" || specifier.startsWith("@owlauth/client/")) {
      fail(`forbidden browser SDK import (${specifier})`);
    } else if (specifier.startsWith(".")) {
      const target = path.posix.normalize(path.posix.join(path.posix.dirname(relative), specifier));
      const targetOwner = target.split("/", 1)[0];
      if (
        targetOwner !== owner &&
        targetOwner !== "shared" &&
        !(planes.has(owner) && isPlaneContract(target, owner))
      ) {
        fail(`plane boundary forbids import (${specifier})`);
      }
    } else if (specifier.startsWith("/") || specifier.startsWith("#") || specifier.includes("\\")) {
      fail(`use a relative path for internal imports (${specifier})`);
    }
  }

  if (relative === "vite-env.d.ts" || relative === "test-setup.ts") {
    return violations;
  }
  if (owner !== "shared" && owner !== "generated" && !planes.has(owner)) {
    fail("unexpected hosted-web source owner");
    return violations;
  }

  if (relative.endsWith(".css")) {
    // Scan CSS tokens, skipping block comments and keeping quoted literals intact.
    const tokens =
      /\/\*[\s\S]*?\*\/|@(import|source)\s+([^;]+);|url\(\s*([^)]*)\)|["']([^"'\n]*)["']/giu;
    for (const [, directive, argument, url, literal] of source.matchAll(tokens)) {
      if (remoteUrl.test((url ?? literal ?? "").trim().replace(/^["']|["']$/gu, ""))) {
        fail("forbidden remote URL");
      }
      if (url !== undefined) {
        const target = url.trim().replace(/^["']|["']$/gu, "");
        if (target.startsWith(".")) checkImport(target);
      }
      if (argument === undefined) continue;
      const cleaned = argument.replace(/\/\*[\s\S]*?\*\//gu, " ").trim();
      const target = /^(?:url\(\s*)?(?:["']([^"']+)["']|([^\s)]+))/u.exec(cleaned);
      const specifier = target?.[1] ?? target?.[2];
      if (specifier !== undefined && remoteUrl.test(specifier)) fail("forbidden remote URL");
      if (directive === "import" && specifier !== undefined) {
        checkImport(specifier);
        if (specifier === "tailwindcss" && !/\bsource\(\s*none\s*\)\s*$/u.test(cleaned)) {
          fail("Tailwind must disable automatic source discovery with source(none)");
        }
      }
      if (
        directive === "source" &&
        (!planes.has(owner) ||
          relative !== `${owner}/${owner}.css` ||
          !/^["'](?:\.|\.\.\/shared)["']$/u.test(cleaned))
      ) {
        fail(`unexpected Tailwind source (${cleaned})`);
      }
    }
    return [...new Set(violations)];
  }

  const tree = ts.createSourceFile(relative, source, ts.ScriptTarget.Latest, true);
  if (owner === "generated") {
    if (
      ![...planes].some((plane) => isPlaneContract(relative, plane)) ||
      tree.statements.some(
        (node) => !ts.isInterfaceDeclaration(node) && !ts.isTypeAliasDeclaration(node),
      )
    ) {
      fail("generated contract must be an allowlisted, type-only and import-free file");
    }
  }

  function walkNode(node) {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier !== undefined
    ) {
      if (ts.isStringLiteral(node.moduleSpecifier)) checkImport(node.moduleSpecifier.text);
      else fail("module specifier must be a string literal");
    } else if (ts.isImportTypeNode(node)) {
      if (owner === "generated") fail("generated contract must be import-free");
      else if (ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) {
        checkImport(node.argument.literal.text);
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      fail("use a static ES module import");
    }

    if (owner !== "generated") {
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        fail("forbidden dynamic import");
      }
      if (ts.isIdentifier(node) && node.text === "require") fail("forbidden CommonJS require");
      if (ts.isMetaProperty(node) && node.keywordToken === ts.SyntaxKind.ImportKeyword) {
        fail("forbidden import.meta; use static source imports");
      }

      if (ts.isIdentifier(node)) {
        const forbidden = forbiddenNames.get(node.text);
        if (forbidden !== undefined && !isConsoleLocaleStorage(relative, node))
          fail(`forbidden ${forbidden} (${node.text})`);
      }
      if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node) || ts.isJsxText(node)) {
        if (
          remoteUrl.test(node.text) &&
          !isDocsAnchorUrl(relative, node) &&
          !isExamplePlaceholder(relative, node)
        )
          fail("forbidden remote URL");
      }

      const propertyNode = ts.isPropertyAccessExpression(node)
        ? node.name
        : ts.isElementAccessExpression(node)
          ? node.argumentExpression
          : ts.isBindingElement(node)
            ? (node.propertyName ?? node.name)
            : ts.isPropertyAssignment(node)
              ? node.name
              : undefined;
      if (
        propertyNode !== undefined &&
        (ts.isIdentifier(propertyNode) || ts.isStringLiteralLike(propertyNode))
      ) {
        const property = propertyNode.text;
        const forbidden = forbiddenNames.get(property);
        if (forbidden !== undefined && !isConsoleLocaleStorage(relative, propertyNode))
          fail(`forbidden ${forbidden} (${property})`);
        if (property === "style" && !isIntlNumberStyle(node))
          fail("forbidden inline or DOM style access");
        if (
          property === "cookie" &&
          (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))
        ) {
          fail("forbidden browser persistence (cookie)");
        }
      }
      if (ts.isJsxAttribute(node) && ts.isIdentifier(node.name) && node.name.text === "style") {
        fail("forbidden inline style");
      }
    }

    ts.forEachChild(node, walkNode);
  }

  walkNode(tree);
  return [...new Set(violations)];
}

async function main() {
  const sourceFiles = (await walk(sourceRoot)).filter(
    (file) => /\.(?:[cm]?[jt]sx?|css)$/u.test(file) && !/\.test\.[cm]?[jt]sx?$/u.test(file),
  );
  const failures = [];
  for (const file of sourceFiles.sort()) {
    const relative = path.relative(sourceRoot, file).split(path.sep).join("/");
    failures.push(...checkSource(relative, await readFile(file, "utf8")));
  }

  if (failures.length > 0) {
    throw new Error(`Hosted-web source boundary validation failed:\n- ${failures.join("\n- ")}`);
  }
  console.log(
    `Validated ${sourceFiles.length} hosted-web source files and plane import boundaries.`,
  );
}

if (
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  await main();
}
