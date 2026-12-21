import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // The read service (sentiread) on loopback; nginx does the same in production.
      "/api": "http://127.0.0.1:8081",
    },
  },
  // Mantine + Recharts in one bundle is ~1 MB minified; fine for an internal tool.
  build: { outDir: "dist", chunkSizeWarningLimit: 1500 },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    css: false,
  },
});
