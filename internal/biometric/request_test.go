package biometric

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
)

// TestRequestLifetime checks overlap, canceled success and stale callbacks.
func TestRequestLifetime(t *testing.T) {
	var r requests
	id, first := r.begin()
	if _, other := r.begin(); other != nil {
		t.Fatal("overlapping operation accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.finish(id, Result{Data: []byte("late")})
	if got := wait(ctx, first); got.Err != context.Canceled || got.Data != nil {
		t.Fatalf("canceled result: %v", got)
	}
	next, second := r.begin()
	r.finish(id, Result{Data: []byte("stale")})
	r.finish(next, Result{Data: []byte("new")})
	r.finish(next, Result{Data: []byte("duplicate")})
	if got := wait(context.Background(), second); got.Err != nil || string(got.Data) != "new" {
		t.Fatalf("unexpected result: %v", got)
	}
}

// TestNativeErrors checks the stable JNI contract, including unknown failures.
func TestNativeErrors(t *testing.T) {
	if !errors.Is(nativeError(-1), fyne.ErrBiometricsUnavailable) {
		t.Fatal("negative result code must report unavailable biometrics")
	}
	for code, want := range []error{
		nil,
		fyne.ErrBiometricsUnsupported,
		fyne.ErrBiometricsUnavailable,
		fyne.ErrBiometricsNotEnrolled,
		fyne.ErrBiometricsLockedOut,
		fyne.ErrBiometricsCanceled,
		fyne.ErrBiometricsBusy,
		fyne.ErrBiometricKeyUnavailable,
		fyne.ErrInvalidCiphertext,
		fyne.ErrBiometricsUnavailable,
	} {
		if !errors.Is(nativeError(code), want) {
			t.Fatalf("code %d: want %v", code, want)
		}
	}
}

// TestPrepare checks alias isolation and pre-dispatch validation.
func TestPrepare(t *testing.T) {
	seen := map[string]bool{}
	for _, id := range []string{"a", "a\x00", "🔐", "fyne-secret-preferences", "fyne-biometric-v1"} {
		alias, err := prepare("seal", id, "Protect 🔐", nil)
		if err != nil || !strings.HasPrefix(alias, "fyne-biometrics-v1-") || seen[alias] {
			t.Fatalf("bad namespace for %q", id)
		}
		seen[alias] = true
		if other, err := prepare("remove", id, "", nil); err != nil || other != alias {
			t.Fatal("inconsistent alias")
		}
	}
	for _, action := range []string{"seal", "open", "remove"} {
		if _, err := prepare(action, "", "reason", nil); err == nil {
			t.Fatal("accepted empty key ID")
		}
	}
	valid := make([]byte, 29)
	valid[0] = 1
	for _, action := range []string{"seal", "open"} {
		if _, err := prepare(action, "key", "", valid); err == nil {
			t.Fatal("accepted empty reason")
		}
		if _, err := prepare(action, "key", "reason", valid); err != nil {
			t.Fatal(err)
		}
	}
	for _, data := range [][]byte{nil, valid[:28], append([]byte{2}, valid[1:]...)} {
		if _, err := prepare("open", "key", "reason", data); !errors.Is(err, fyne.ErrInvalidCiphertext) {
			t.Fatal("accepted malformed ciphertext")
		}
	}
}

// TestDeadline checks cancellation while the native prompt is still pending.
func TestDeadline(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	var r requests
	id, pending := r.begin()
	got := wait(ctx, pending)
	if got.Err != context.DeadlineExceeded || got.Data != nil {
		t.Fatal("deadline ignored")
	}
	r.finish(id, got)
	if _, next := r.begin(); next == nil {
		t.Fatal("request not retired")
	}
}

// fakeBridge records dispatches without using Android or performing cryptography.
type fakeBridge struct {
	actions chan string
	failure error
}

// post records the operation and simulates immediate dispatch failures.
func (b fakeBridge) post(_ int64, action, _, _ string, _ []byte) error {
	if b.failure != nil {
		return b.failure
	}
	b.actions <- action
	return nil
}

// TestBiometricDispatch checks cancellation, busy handling and reuse after bridge failure.
func TestBiometricDispatch(t *testing.T) {
	actions := make(chan string, 2)
	s := service{
		queue:  &requests{},
		bridge: fakeBridge{failure: fyne.ErrBiometricsUnavailable},
	}
	if !errors.Is(s.Check(), fyne.ErrBiometricsUnavailable) {
		t.Fatal("lost dispatch failure")
	}
	s.bridge = fakeBridge{actions: actions}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan Result, 1)
	// open waits for a fake prompt so the test can cancel it in flight.
	open := func() {
		data := make([]byte, 29)
		data[0] = 1
		output, err := s.Open(ctx, "sample", "Read sample", data)
		done <- Result{
			Data: output,
			Err:  err,
		}
	}
	go open()
	select {
	case action := <-actions:
		if action != "open" {
			t.Fatal(action)
		}
	case <-time.After(time.Second):
		t.Fatal("no open dispatch")
	}
	if !errors.Is(s.RemoveKey("sample"), fyne.ErrBiometricsBusy) {
		t.Fatal("overlap allowed")
	}
	cancel()
	select {
	case got := <-done:
		if got.Err != context.Canceled || got.Data != nil {
			t.Fatal("canceled open returned data or wrong error")
		}
	case <-time.After(time.Second):
		t.Fatal("canceled open blocked")
	}
	select {
	case action := <-actions:
		if action != "cancel" {
			t.Fatal(action)
		}
	default:
		t.Fatal("prompt was not canceled")
	}
	if _, pending := s.queue.begin(); pending == nil {
		t.Fatal("canceled request retained")
	}
}
