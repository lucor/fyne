package biometric

import (
	"context"

	"fyne.io/fyne/v2"
)

// Unsupported provides the service on test apps and unsupported platforms.
type Unsupported struct{}

// Check reports that biometric protection is unsupported.
func (Unsupported) Check() error { return fyne.ErrBiometricsUnsupported }

// Seal rejects protection requests.
func (Unsupported) Seal(context.Context, string, string, []byte) ([]byte, error) {
	return nil, fyne.ErrBiometricsUnsupported
}

// Open rejects decryption requests.
func (Unsupported) Open(context.Context, string, string, []byte) ([]byte, error) {
	return nil, fyne.ErrBiometricsUnsupported
}

// RemoveKey rejects key removal.
func (Unsupported) RemoveKey(string) error { return fyne.ErrBiometricsUnsupported }
