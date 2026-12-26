import { afterAll, afterEach, beforeEach, expect } from "vitest";
import { installedBinary, isolateEnvironment, removeIsolation } from "./isolation.js";

// vitest.config.ts setupFiles: no test reaches a qbit-vault installed on the machine (see test/isolation.ts).
isolateEnvironment();
beforeEach(isolateEnvironment);
afterEach(async () => {
	const found = await installedBinary(process.env, process.cwd());
	expect(found, `this test would run an installed qbit-vault (${found}); use useFake or an unresolvable QBIT_VAULT_BIN`).toBeUndefined();
});
afterAll(removeIsolation);
