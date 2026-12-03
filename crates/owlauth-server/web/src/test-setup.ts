import "@testing-library/jest-dom/vitest";

Object.defineProperties(navigator, {
  language: { configurable: true, value: "en" },
  languages: { configurable: true, value: ["en"] },
});
