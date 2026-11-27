package main

import "fmt"

func main() {
	p, _ := NewArgonParams(3, 4, MemMib(256))
	k := p.Hash([]byte("password"), []byte("somesalt"))
	fmt.Printf("%x\n", k)
	s := k.Derive("space:main")
	fmt.Printf("%x\n", s)
}
