package biometric

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"testing"
	"time"

	"fyne.io/fyne/v2"
)

// testAlias isolates test keys from persistent application data.
func testAlias(t *testing.T) string {
	t.Helper()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("test-%x", id)
}

// TestIOSDispatch exercises native completion and pre-canceled requests without prompting.
func TestIOSDispatch(t *testing.T) {
	s := New()
	switch err := s.Check(); err {
	case nil, fyne.ErrBiometricsNotEnrolled, fyne.ErrBiometricsLockedOut, fyne.ErrBiometricsUnavailable:
	default:
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if data, err := s.Seal(ctx, "test", "Canceled", nil); err != context.Canceled || data != nil {
		t.Fatalf("canceled seal: %v", err)
	}
}

// TestIOSDevice requires an interactive, signed iOS test host with biometrics
// enrolled. Leave the timeout prompt untouched and approve all other prompts.
func TestIOSDevice(t *testing.T) {
	if os.Getenv("FYNE_TEST_BIOMETRICS") != "1" {
		t.Skip("requires interactive biometric approval")
	}
	s := New()
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a, b := testAlias(t), testAlias(t)
	if err := s.RemoveKey(a); err != nil {
		t.Fatal(err)
	}
	defer s.RemoveKey(a)
	defer s.RemoveKey(b)
	sample := bytes.Repeat([]byte{0, 255, 1, 42}, 256)
	// seal checks the public framing contract for each independently generated key.
	seal := func(alias string) []byte {
		t.Helper()
		data, err := s.Seal(ctx, alias, "Protect test data", sample)
		if err != nil || len(data) < 29 || data[0] != 1 {
			t.Fatalf("seal: %v", err)
		}
		return data
	}
	// open checks that failures never return any plaintext.
	open := func(alias string, data []byte, want error) {
		t.Helper()
		got, err := s.Open(ctx, alias, "Read test data", data)
		if err != want {
			t.Fatalf("open: got %v, want %v", err, want)
		}
		if (err == nil && !bytes.Equal(got, sample)) || (err != nil && got != nil) {
			t.Fatal("unexpected plaintext")
		}
	}
	first, second := seal(a), seal(b)
	// Go can return before Security dismisses the prompt. A stuck native
	// request would leave the next Open busy until manual cancellation.
	timed, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	got, err := s.Open(timed, a, "Wait for timeout without authenticating", first)
	if err != context.DeadlineExceeded || got != nil {
		t.Fatalf("timed open: %v, nil output: %t", err, got == nil)
	}
	time.Sleep(time.Second) // Allow the asynchronous cancellation reply to retire the prompt.
	open(a, first, nil)
	open(b, first, fyne.ErrInvalidCiphertext)
	modified := bytes.Clone(first)
	modified[len(modified)-1] ^= 1
	open(a, modified, fyne.ErrInvalidCiphertext)
	open(a, first, nil)
	for i := 0; i < 2; i++ {
		if err := s.RemoveKey(a); err != nil {
			t.Fatal(err)
		}
	}
	open(a, first, fyne.ErrBiometricKeyUnavailable)
	open(b, second, nil)
	open(a, seal(a), nil)
	open(a, first, fyne.ErrInvalidCiphertext)
}
