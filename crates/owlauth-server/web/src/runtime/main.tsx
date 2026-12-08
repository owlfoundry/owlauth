import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App, bootstrapLocale } from "./App";
import { applyDocumentLocale } from "../shared/i18n/locale";
import { consumeBootstrap } from "./bootstrap";
import "./runtime.css";

const bootstrap = consumeBootstrap();
applyDocumentLocale(bootstrapLocale(bootstrap));
const root = document.getElementById("owlauth-root");
if (root === null) throw new Error("OwlAuth shell root is missing");

createRoot(root).render(
  <StrictMode>
    <App bootstrap={bootstrap} />
  </StrictMode>,
);
