import { defineConfig } from "vite"
import react from "@vitejs/plugin-react"
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, host: true },
  build: {
    target: "esnext",
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules")) {
            if (id.includes("recharts"))      return "recharts"
            if (id.includes("framer-motion")) return "framer"
            if (id.includes("lucide-react"))  return "lucide"
            return "vendor"
          }
        }
      }
    }
  },
  preview: { port: 5173, host: true }
})
