import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import path from "path";

// Wspolny kod z reszta projektu (drzewo Merkle, fazy, adresy, format dowodu) importujemy
// z ../scripts, IDL z ../target, a pliki obwodu z ../circuits/build — przegladarka liczy
// dokladnie to samo co testy i program.
export default defineConfig({
  plugins: [
    react(),
    // web3.js, anchor, snarkjs i circomlibjs oczekuja m.in. Buffer/process z Node
    nodePolyfills({ globals: { Buffer: true, global: true, process: true } }),
  ],
  resolve: {
    alias: {
      "@shared": path.resolve(__dirname, "../scripts"),
      "@target": path.resolve(__dirname, "../target"),
      "@circuits": path.resolve(__dirname, "../circuits/build"),
    },
    // Jedna kopia bibliotek, takze dla plikow z ../scripts (inaczej PublicKey z dwoch
    // kopii web3.js nie bylby rozpoznawany jako ten sam typ).
    dedupe: [
      "@solana/web3.js", "@coral-xyz/anchor", "buffer", "circomlibjs", "snarkjs",
      "vite-plugin-node-polyfills",
    ],
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/api": "http://127.0.0.1:3001" },
    // npm run dev:all wylacza HMR: gdy liczenie dowodu ZK chwilowo zablokuje karte,
    // zerwane polaczenie HMR powodowalo przeladowanie strony (i zablokowanie sejfu).
    hmr: process.env.ZKVOTE_NO_HMR === "1" ? false : undefined,
    fs: { allow: [".."] },
  },
  optimizeDeps: { esbuildOptions: { target: "es2020" } },
  build: { target: "es2020", chunkSizeWarningLimit: 4000 },
});
