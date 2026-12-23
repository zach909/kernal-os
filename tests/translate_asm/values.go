package main

import (
	"fmt"
	"sort"
	"strings"
)

type Animal interface{ Sound() string }
type Dog struct {
	name string
	age  int
}
type Cat struct{ name string }

func (d *Dog) Sound() string { return d.name + " woof" }
func (c *Cat) Sound() string { return c.name + " meow" }

func sum(xs []int) int {
	t := 0
	for _, x := range xs {
		t += x
	}
	return t
}

func main() {
	xs := []int{3, 1, 2}
	xs = append(xs, 10)
	sort.Ints(xs)
	fmt.Println(xs, len(xs), sum(xs), xs[1:3])
	m := map[string]int{"b": 2, "a": 1}
	m["c"]++
	fmt.Println(m, m["zz"])
	if v, ok := m["a"]; ok {
		fmt.Println("has", v)
	}
	animals := []Animal{&Dog{"rex", 3}, &Cat{"tom"}}
	for i, a := range animals {
		fmt.Println(i, a.Sound())
	}
	var sb strings.Builder
	for i := 0; i < 3; i++ {
		sb.WriteString(strings.Repeat("ab", i))
	}
	fmt.Printf("%s|%d|%.3f|%v|%t\n", sb.String(), 42, 3.14159, 2.5, true)
	fmt.Println(1<<40, -7/2, -7%3, 3.0, 2.5*2, 1234567.0, 1e21, 0.1+0.2)
	big := 9223372036854775807
	big++
	fmt.Println(big)
	for i, c := range "héy" {
		fmt.Println(i, string(c))
	}
}
