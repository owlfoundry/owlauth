import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "./App";
import { consumeBootstrap } from "./bootstrap";
import "./runtime.css";

const bootstrap = consumeBootstrap();
const root = document.getElementById("owlauth-root");
if (root === null) throw new Error("OwlAuth shell root is missing");

createRoot(root).render(
  <StrictMode>
    <App bootstrap={bootstrap} />
  </StrictMode>,
);
