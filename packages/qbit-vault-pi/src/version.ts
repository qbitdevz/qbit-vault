/** A release tag as the binary prints it (`v1.16.2`, `1.16.2-rc.1`). Anything else is not shown. */
const VERSION = /^v?\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.-]{1,32})?$/;

/** The value when it is a plain version string, otherwise undefined: text from the binary is never put in the UI unchecked. */
export function version(value: unknown): string | undefined {
	return typeof value === "string" && VERSION.test(value) ? value : undefined;
}
