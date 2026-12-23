package main

import (
	"fmt"
	"strings"
)

type Rect struct {
	W, H int
	Name string
}

func (r Rect) Area() int {
	return r.W * r.H
}

func (r *Rect) Grow(n int) {
	r.W += n
}

func NewRect(w int, h int) *Rect {
	return &Rect{W: w, H: h, Name: "r"}
}

func fibs(n int) []int {
	out := []int{0, 1}
	for len(out) < n {
		out = append(out, out[len(out)-1]+out[len(out)-2])
	}
	return out
}

func classify(n int) string {
	switch {
	case n < 0:
		return "neg"
	case n == 0:
		return "zero"
	default:
		return "pos"
	}
}

func main() {
	r := NewRect(3, 4)
	r.Grow(2)
	fmt.Println(r.Area(), r.Name)
	fs := fibs(10)
	fmt.Println(len(fs), fs[9])
	total := 0
	for i, f := range fs {
		if i%2 == 0 {
			total += f
		}
	}
	fmt.Println("total", total)
	m := map[string]int{"one": 1}
	m["two"] += 2
	if v, ok := m["two"]; ok {
		fmt.Println("two is", v)
	}
	if _, ok := m["six"]; !ok {
		fmt.Println("no six")
	}
	fmt.Println(classify(-3), classify(0), classify(8))
	for i := 0; i < 3; i++ {
		fmt.Print(i, ",")
	}
	fmt.Println()
	s := strings.Repeat("ab", 3)
	fmt.Println(strings.ToUpper(s), len(s), s[1:4])
	grid := make([][]int, 2)
	for i := range grid {
		grid[i] = make([]int, 3)
	}
	grid[1][2] = 5
	fmt.Println(grid[1][2] + grid[0][0])
	x, y := 10, 3
	x, y = y, x
	fmt.Printf("%d %d %.1f\n", x, y, float64(y)/float64(x))
	for _, c := range "hi" {
		fmt.Println(string(c))
	}
	fmt.Println(-7/2, -7%3)
}
