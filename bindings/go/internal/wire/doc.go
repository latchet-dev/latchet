// Package wire holds the Latchet wire formats: every byte a node reads from or
// writes to the network goes through one of its parsers or encoders.
//
// The parsers accept exactly what the protocol specification allows, enforce
// every length limit before they allocate, and never panic on any input.
package wire
