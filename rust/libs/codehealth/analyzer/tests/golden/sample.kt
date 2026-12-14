import kotlin.math.max

fun evaluateBucket(values: List<Int>): Int {
    var total = 0
    for (v in values) {
        if (v > 0 && v < 100) {
            total += max(v, 1)
        }
    }
    return when {
        total > 50 -> total
        else -> 0
    }
}
