import { format } from "./helper";

export function evaluateRisk(values: number[], limit: number): number {
  let score = 0;
  for (const v of values) {
    if (v > limit && v < 100) {
      score += v;
    }
  }
  try {
    return score > 0 ? score : 0;
  } catch (_e) {
    // intentional fallback
    return 0;
  }
}
