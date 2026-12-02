const units = [
  [86_400, "d"],
  [3_600, "h"],
  [60, "m"],
  [1, "s"],
] as const;

/** Formats elapsed whole seconds without dropping a remainder. */
export function formatDuration(seconds: number): string {
  if (!Number.isSafeInteger(seconds) || seconds < 0) return "—";
  let remaining = seconds;
  const parts: string[] = [];
  for (const [divisor, suffix] of units) {
    const count = Math.floor(remaining / divisor);
    if (count > 0) parts.push(`${String(count)}${suffix}`);
    remaining %= divisor;
  }
  return parts.join(" ") || "0s";
}

export function truncateId(value: string, leading = 8, trailing = 4): string {
  return value.length <= leading + trailing + 1
    ? value
    : `${value.slice(0, leading)}…${value.slice(value.length - trailing)}`;
}
