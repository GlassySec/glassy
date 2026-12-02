// Builds the self-contained HTML export page: exactly one JS file (IIFE, no
// code splitting) and one CSS file with fixed names, so blackbox can inline
// them into each export and allow them by hash in the export's CSP.
import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  // Library mode doesn't replace this by itself; React needs it for its
  // production build.
  define: { "process.env.NODE_ENV": JSON.stringify("production") },
  publicDir: false,
  build: {
    outDir: "dist/export",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    sourcemap: false,
    lib: {
      entry: fileURLToPath(new URL("./src/export/main.tsx", import.meta.url)),
      formats: ["iife"],
      name: "BlackboxExport",
      fileName: () => "export.js",
      cssFileName: "export",
    },
  },
});
