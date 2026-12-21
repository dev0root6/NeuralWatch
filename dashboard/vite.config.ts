import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // NW_API_TARGET lets scripts/e2e.sh point a second dashboard at an
      // isolated test agent without touching the real one on :8000.
      "/api": process.env.NW_API_TARGET ?? "http://localhost:8000",
    },
  },
});
