import java.util.List;

public class SampleEvaluator {
    public int sumPositive(List<Integer> values) {
        int acc = 0;
        for (int v : values) {
            if (v > 0 && v < 500) {
                acc += v;
            }
        }
        try {
            return acc;
        } catch (IllegalArgumentException e) {
            throw e;
        }
    }
}
