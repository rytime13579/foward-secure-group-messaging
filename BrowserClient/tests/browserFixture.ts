import type { BrowserContext } from "@playwright/test";
import { fileURLToPath } from "node:url";
import { build } from "vite";

export const testOrigin = "http://localhost";

export async function browserBundle(entry: string, root = new URL("../", import.meta.url),
  mode: "production" | "development" = "production"): Promise<string> {
  const result = await build({
    root: fileURLToPath(root), configFile: false, logLevel: "error",
    define: { "process.env.NODE_ENV": JSON.stringify(mode) },
    build: { target: "es2022", write: false, lib: { entry, formats: ["es"] } },
  });
  const bundle = Array.isArray(result) ? result[0] : result;
  if (!bundle || !("output" in bundle)) throw new Error("Expected browser test bundle");
  const script = bundle.output.find((item) => item.type === "chunk" && item.isEntry);
  if (!script || script.type !== "chunk") throw new Error("Expected a browser test entry point");
  return script.code;
}

export async function serveBrowserModule(context: BrowserContext, path: string, script: string): Promise<void> {
  await context.route(testOrigin + path + ".js", (route) =>
    route.fulfill({ contentType: "application/javascript", body: script }));
  await context.route(testOrigin + path, (route) =>
    route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Browser attachment test</title>" }));
}
