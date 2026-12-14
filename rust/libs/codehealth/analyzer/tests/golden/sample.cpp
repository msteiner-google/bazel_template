#include <vector>

int accumulate_valid(const std::vector<int>& vals) {
    int sum = 0;
    for (int v : vals) {
        if (v > 0 && v < 1000) {
            sum += v;
        }
    }
    try {
        return sum;
    } catch (...) {
        return -1;
    }
}
