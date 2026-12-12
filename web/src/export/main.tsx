// Entry point of the self-contained HTML export (built by vite.export.config.ts
// into dist/export/export.js + export.css, which helmlock inlines into each
// exported file under a hash-based CSP). Reads the session from the inert
// <script type="application/json" id="helmlock-data"> element; no network.
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { applyTheme, initialTheme } from "@/lib/theme";
import { ExportView, type ExportData } from "@/export/ExportView";
import "@/index.css";

const root = document.getElementById("root");
const raw = document.getElementById("helmlock-data")?.textContent;
if (root && raw) {
  applyTheme(initialTheme());
  const data = JSON.parse(raw) as ExportData;
  createRoot(root).render(
    <StrictMode>
      <ExportView data={data} />
    </StrictMode>,
  );
}
