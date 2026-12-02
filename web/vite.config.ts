import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) },
  },
  build: {
    // Embedded into the Rust binary via rust-embed (crates/server).
    outDir: "dist",
    emptyOutDir: true,
    // No inline scripts: the server's CSP is `script-src 'self'`.
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    // Dev loop: run `blackbox up --no-open --port 7777`, then open the printed
    // sign-in link with the port changed to 5173. `changeOrigin` makes the
    // Host header match what the server allows. Cookies ignore ports, so the
    // session cookie works through the proxy.
    proxy: Object.fromEntries(
      ["/api", "/auth"].map((p) => [
        p,
        { target: process.env.BLACKBOX_API ?? "http://127.0.0.1:7777", changeOrigin: true },
      ]),
    ),
  },
  test: {
    environment: "jsdom",
    globals: false,
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
