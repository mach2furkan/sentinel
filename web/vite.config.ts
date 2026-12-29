import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

const target = process.env.SENTINEL_API ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target, changeOrigin: true, ws: true },
    },
  },
});
