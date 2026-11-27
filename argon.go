package main

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

func MemKib(n uint32) uint32 { return n }
func MemMib(n uint32) uint32 { return n << 10 }
func MemGib(n uint32) uint32 { return n << 20 }

type ArgonParams struct {
	Iterations  uint32
	Parallelism uint8
	Memory      uint32
}

var DefaultArgonParams ArgonParams = ArgonParams{
	Iterations:  3,
	Parallelism: 4,
	Memory:      MemMib(256),
}

var LowArgonParams ArgonParams = ArgonParams{
	Iterations:  3,
	Parallelism: 4,
	Memory:      MemMib(64),
}

var HighArgonParams ArgonParams = ArgonParams{
	Iterations:  3,
	Parallelism: 4,
	Memory:      MemGib(1),
}

var ParanoidArgonParams ArgonParams = ArgonParams{
	Iterations:  1,
	Parallelism: 4,
	Memory:      MemGib(2),
}

// Validate проверяет базовые ограничения Argon2id.
func (p ArgonParams) Validate() error {
	if p.Iterations < 1 {
		return errors.New("argon2: iterations must be >= 1")
	}
	if p.Parallelism < 1 {
		return errors.New("argon2: parallelism must be >= 1")
	}
	if p.Memory < 8*uint32(p.Parallelism) {
		return fmt.Errorf(
			"argon2: memory (%d KiB) must be at least 8*parallelism (%d KiB)",
			p.Memory, 8*uint32(p.Parallelism),
		)
	}
	return nil
}

func NewArgonParams(iterations uint32, parallelism uint8, memory uint32) (ArgonParams, error) {
	p := ArgonParams{iterations, parallelism, memory}
	err := p.Validate()
	return p, err
}

type Key [32]byte

func (k Key) Derive(info string) Key {
	var out Key
	child, err := hkdf.Expand(sha256.New, k[:], info, 32)
	if err != nil {
		panic(err)
	}
	copy(out[:], child)
	return out
}

func (p ArgonParams) Hash(password, salt []byte) Key {
	var out Key
	raw := argon2.IDKey(
		password,
		salt,
		p.Iterations,
		p.Memory,
		p.Parallelism,
		32,
	)
	copy(out[:], raw)
	return out
}
