import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider } from "react-router/dom";

import { ControlRoot } from "./app/ControlRoot";
import { createControlApp } from "./app/bootstrap";
import "./control.css";

const root = document.getElementById("owlauth-root");
if (root === null) throw new Error("OwlAuth Control shell root is missing");
const { initialLocale, router } = createControlApp();
createRoot(root).render(
  <StrictMode>
    <ControlRoot initialLocale={initialLocale}>
      <RouterProvider router={router} />
    </ControlRoot>
  </StrictMode>,
);
