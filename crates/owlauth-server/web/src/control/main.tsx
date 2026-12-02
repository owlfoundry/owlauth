import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { OwlAuthMark } from "../shared/brand/OwlAuthMark";
import "./control.css";

const root = document.getElementById("owlauth-root");
if (root === null) throw new Error("OwlAuth shell root is missing");

createRoot(root).render(
  <StrictMode>
    <main className="owl-technical-grid grid min-h-dvh place-items-center p-6">
      <section className="w-full max-w-lg rounded-md border border-owl-border bg-owl-surface p-8">
        <div className="owl-plate-mark mb-6">
          <OwlAuthMark size={44} />
        </div>
        <p className="owl-marker-label">OwlAuth / control</p>
        <h1 className="mt-2 text-2xl font-semibold tracking-tight" tabIndex={-1}>
          Management Console
        </h1>
        <p className="mt-2 text-sm text-owl-muted">
          Console routes and operator workflows will be available in the next implementation phase.
        </p>
      </section>
    </main>
  </StrictMode>,
);
