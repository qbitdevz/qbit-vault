import { defineConfig } from "vitest/config";

export default defineConfig({
	test: {
		// Every test runs with no real qbit-vault reachable (test/isolation.ts).
		setupFiles: ["./test/setup.ts"],
	},
});
