import { interpolate } from "./format";
import type { MessageParams } from "./format";

export function translator<Key extends string>(catalog: Readonly<Record<Key, string>>) {
  return (key: Key, params?: MessageParams): string => interpolate(catalog[key], params);
}

/** Split a translated sentence around a rich text slot, retaining the locale's word order. */
export function splitMessage(message: string, slot: string): readonly [string, string] {
  const marker = `{${slot}}`;
  const index = message.indexOf(marker);
  return index < 0
    ? [message, ""]
    : [message.slice(0, index), message.slice(index + marker.length)];
}
