// Copyright 2026 Imran Hafeez (RZA)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/// <reference types="vitest" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";
import { tokenBootstrapProxy } from "./src/lib/bootstrapProxy.ts";

// Dev proxy target: run the backend and point VITE_PROXY at its printed URL.
const proxyTarget = process.env.VITE_PROXY || "http://127.0.0.1:8000";
export default defineConfig({
  // Tailwind 4 runs as a Vite plugin; there is no PostCSS pipeline and no
  // autoprefixer any more (Lightning CSS inside Tailwind handles prefixes).
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
  },
  build: {
    // Build INTO the Python package, not beside it. Anything outside
    // replicant/ is absent from a wheel, so a `pip install` used to produce a
    // web UI that could never be served. setuptools picks this up via
    // package-data in pyproject.toml.
    outDir: "../replicant/webui_dist",
    emptyOutDir: true,
  },
  server: {
    // Vite 8 refuses to serve a file outside the project root unless it is
    // allowed here. TechniqueDiagram.test.tsx imports the real technique
    // catalog with `?raw` so its coverage check reads the shipped entries
    // rather than a fixture that could drift from them, and the catalog lives
    // in the Python package one level up. Without this the suite fails with
    // "Denied ID .../technique-catalog.yaml?raw".
    //
    // Scoped to the repository root rather than disabling `fs.strict`: the dev
    // server is a developer tool, but it is still a server, and the difference
    // between "this tree" and "any path on the machine" is worth keeping.
    fs: { allow: [path.resolve(import.meta.dirname, "..")] },
    proxy: {
      // Preserve the browser-facing Host. Cookie-authenticated writes and the
      // terminal compare Origin with Host; rewriting only Host to the backend
      // target makes a legitimate localhost:5173 request look cross-origin.
      [tokenBootstrapProxy]: { target: proxyTarget, changeOrigin: false },
      "/api": { target: proxyTarget, changeOrigin: false },
      "/ws": { target: proxyTarget, ws: true, changeOrigin: false },
    },
  },
  test: {
    // jsdom, not happy-dom: URL cleanup and browser-facing components rely on a
    // real Location, History, and storage implementation.
    environment: "jsdom",
    // Without this, vitest stubs every CSS import to an empty module, INCLUDING
    // `index.css?raw`, and theme.test.ts would assert against "" and pass on
    // nothing. Measured before adding: the raw import had length 0.
    css: true,
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
