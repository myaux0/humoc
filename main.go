package main

import "fmt"

func main() {
	p, _ := NewArgonParams(3, 4, MemMib(64))
	k := p.Hash([]byte("password"), []byte("somesalt"))
	fmt.Println(k);
}