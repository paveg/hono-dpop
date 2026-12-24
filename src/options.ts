/**
 * Throw unless `value` is a number of 0 or more (`Infinity` included).
 *
 * Every comparison with `NaN` is false, so a `NaN` limit (`Number()` of an unset environment
 * variable) would silently turn off the check it configures.
 */
export function assertNonNegativeNumber(name: string, value: unknown): void {
	if (typeof value !== "number" || !(value >= 0)) {
		throw new TypeError(`${name} must be a non-negative number, got ${String(value)}`);
	}
}
