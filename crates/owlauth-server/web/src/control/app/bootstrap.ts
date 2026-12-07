import { initializeConsoleLocale } from "../i18n/locale";
import { createControlRouter } from "./router";

export function createControlApp() {
  // Consume the URL hint before the router captures its initial location.
  const initialLocale = initializeConsoleLocale();
  return { initialLocale, router: createControlRouter() };
}
