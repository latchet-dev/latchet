//go:build !go1.25

package identity

import "crypto/tls"

// KeyExchange returns nothing: this version of crypto/tls does not tell.
func KeyExchange(tls.ConnectionState) string { return "" }
