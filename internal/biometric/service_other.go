//go:build !android && !ios

package biometric

// New returns the unsupported platform service.
func New() Unsupported { return Unsupported{} }
