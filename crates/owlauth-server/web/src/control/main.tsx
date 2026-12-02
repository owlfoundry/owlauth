import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider } from "react-router/dom";

import { createControlRouter } from "./app/router";
import "./control.css";

const root = document.getElementById("owlauth-root");
if (root === null) throw new Error("OwlAuth Control shell root is missing");
const router = createControlRouter();
createRoot(root).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
