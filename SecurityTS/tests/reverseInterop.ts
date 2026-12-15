import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

test("Python verifies the TypeScript primitive-level HPKE, Welcome, message and tree path vectors", () => {
  const cwd = fileURLToPath(new URL("../../", import.meta.url));
  const input = execFileSync(process.execPath, ["SecurityTS/tests/emitInterop.ts"], { cwd, timeout: 10_000 });
  execFileSync(process.env.SECURITY_INTEROP_PYTHON ?? "python",
    ["-m", "SecurityTS.tests.generate_vectors", "--verify-typescript"], { cwd, input, timeout: 10_000 });
});
