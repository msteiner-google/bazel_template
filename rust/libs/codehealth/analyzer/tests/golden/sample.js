import { normalize } from "./util.js";

export function filterItems(items, active) {
  const out = [];
  for (const item of items) {
    if (active || item.priority > 1) {
      out.push(normalize(item));
    }
  }
  return out;
}
