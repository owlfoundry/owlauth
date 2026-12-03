export function truncateId(value: string, leading = 8, trailing = 4): string {
  return value.length <= leading + trailing + 1
    ? value
    : `${value.slice(0, leading)}…${value.slice(value.length - trailing)}`;
}
