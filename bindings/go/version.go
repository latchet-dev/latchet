//go:build !cgo || latchet_purego || !(linux || darwin) || !(amd64 || arm64 || riscv64)

package latchet

// nodeVersion is the release this module belongs to. The pure-Go node reports
// it to the control plane; scripts/check-versions.py keeps it current.
const nodeVersion = "0.2.6"
