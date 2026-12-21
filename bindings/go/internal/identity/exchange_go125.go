//go:build go1.25

package identity

import "crypto/tls"

// KeyExchange names the key exchange of a connection.
func KeyExchange(state tls.ConnectionState) string {
	if state.CurveID == 0 {
		return ""
	}
	return state.CurveID.String()
}
