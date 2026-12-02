import jsxA11y from "eslint-plugin-jsx-a11y";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

const typedRules = {
  ...reactHooks.configs.flat["recommended-latest"].rules,
  ...jsxA11y.flatConfigs.strict.rules,
  // Make scroll regions and text-only tab panels keyboard reachable.
  "jsx-a11y/no-noninteractive-tabindex": ["error", { roles: ["region", "tabpanel"] }],
  "@typescript-eslint/consistent-type-imports": ["error", { prefer: "type-imports" }],
};

export default tseslint.config(
  {
    ignores: ["dist/**", "node_modules/**", "src/generated/*-openapi.ts"],
  },
  ...tseslint.configs.strictTypeChecked,
  ...tseslint.configs.stylisticTypeChecked,
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: {
      "jsx-a11y": jsxA11y,
      "react-hooks": reactHooks,
    },
    rules: typedRules,
  },
  ...[
    [
      "runtime",
      [
        "**/control/**",
        "**/generated/**",
        "!**/generated/runtime-openapi",
        "!**/generated/runtime-openapi.ts",
      ],
    ],
    [
      "control",
      [
        "**/runtime/**",
        "**/generated/**",
        "!**/generated/control-openapi",
        "!**/generated/control-openapi.ts",
      ],
    ],
    ["shared", ["**/runtime/**", "**/control/**", "**/generated/**"]],
  ].map(([owner, forbidden]) => ({
    files: [`src/${owner}/**/*.{ts,tsx}`],
    rules: {
      "@typescript-eslint/no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["@owlauth/client", "@owlauth/client/**"],
              message: "Hosted Web uses generated plane contracts.",
            },
            { group: forbidden, message: `Import is outside the ${owner} source boundary.` },
          ],
        },
      ],
    },
  })),
  {
    files: ["browser-tests/**/*.ts"],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    files: ["scripts/**/*.mjs", "eslint.config.js", "*.config.ts"],
    ...tseslint.configs.disableTypeChecked,
  },
);
