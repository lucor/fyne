// Package biometric implements Fyne biometric protection.
package biometric

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
)

// Result carries bytes only after a successful operation.
type Result struct {
	Data []byte
	Err  error
}

// requests correlates JNI completions without passing Go pointers to Java.
type requests struct {
	sync.Mutex
	id      int64
	pending chan Result
}

// begin reserves the single prompt slot.
func (r *requests) begin() (int64, <-chan Result) {
	r.Lock()
	defer r.Unlock()
	if r.pending != nil {
		return 0, nil
	}
	r.id++
	r.pending = make(chan Result, 1)
	return r.id, r.pending
}

// finish ignores late and duplicate replies without blocking the Android UI.
func (r *requests) finish(id int64, result Result) {
	r.Lock()
	defer r.Unlock()
	if r.pending != nil && r.id == id {
		r.pending <- result
		r.pending = nil
	}
}

// wait gives cancellation priority even when a native success is already queued.
func wait(ctx context.Context, pending <-chan Result) Result {
	select {
	case result := <-pending:
		if ctx.Err() == nil {
			return result
		}
	case <-ctx.Done():
	}
	return Result{Err: ctx.Err()}
}

// nativeErrors follows the shared Android and iOS result codes, starting with success.
var nativeErrors = [...]error{
	nil,
	fyne.ErrBiometricsUnsupported,
	fyne.ErrBiometricsUnavailable,
	fyne.ErrBiometricsNotEnrolled,
	fyne.ErrBiometricsLockedOut,
	fyne.ErrBiometricsCanceled,
	fyne.ErrBiometricsBusy,
	fyne.ErrBiometricKeyUnavailable,
	fyne.ErrInvalidCiphertext,
}

// nativeError translates native result codes without exposing provider details.
func nativeError(code int) error {
	if code < 0 || code >= len(nativeErrors) {
		return fyne.ErrBiometricsUnavailable
	}
	return nativeErrors[code]
}

// ciphertextOverhead accounts for the version byte, 12-byte nonce and 16-byte tag.
const ciphertextOverhead = 29

// prepare validates shared inputs before dispatch. Its ASCII digest preserves
// arbitrary identifier bytes and bounds the size of the native key identifier.
func prepare(action, keyID, reason string, data []byte) (string, error) {
	if action == "check" {
		return "", nil
	}
	if keyID == "" {
		return "", errors.New("empty biometric key identifier")
	}
	if action != "remove" && strings.TrimSpace(reason) == "" {
		return "", errors.New("empty biometric prompt reason")
	}
	// Both formats use version 1. The iOS provider also validates its ECIES packet.
	if action == "open" && (len(data) < ciphertextOverhead || data[0] != 1) {
		return "", fyne.ErrInvalidCiphertext
	}
	if len(data) > math.MaxInt32-ciphertextOverhead || len(reason) > math.MaxInt32 {
		return "", errors.New("biometric input too large")
	}
	return fmt.Sprintf("fyne-biometrics-v1-%x", sha256.Sum256([]byte(keyID))), nil
}
