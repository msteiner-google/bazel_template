package sample

import "fmt"

func EvaluateScores(scores []int) int {
	total := 0
	for _, s := range scores {
		if s > 0 && s < 100 {
			total += s
		}
	}
	fmt.Println(total)
	return total
}
