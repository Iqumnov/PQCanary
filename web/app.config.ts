import { defineConfig } from "@solidjs/start/config";

export default defineConfig({
  vite: {
    build: {
      target: "es2022"
    },
    esbuild: {
      target: "es2022"
    }
  },
  server: {
    esbuild: {
      options: {
        target: "es2022"
      }
    },
    preset: process.env.NITRO_PRESET || (process.env.CF_PAGES ? "cloudflare-pages" : undefined),
    prerender: {
      routes: [
        "/",
        "/docs",
        "/docs/installation",
        "/docs/fips-203",
        "/docs/cbom-attestation",
        "/docs/cli-reference"
      ],
      crawlLinks: true
    }
  }
});
