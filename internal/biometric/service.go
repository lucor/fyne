package biometric

import (
	"context"

	"fyne.io/fyne/v2"
)

// dispatcher posts a request or reports an immediate failure.
// Accepted operations complete asynchronously through requests.finish.
type dispatcher interface {
	post(id int64, action, alias, reason string, data []byte) error
}

// service shares the single native prompt across app instances.
type service struct {
	queue  *requests
	bridge dispatcher
}

// Check queries strong biometric availability.
func (s service) Check() error { return s.do(context.Background(), "check", "", "", nil).Err }

// RemoveKey deletes the named key without prompting.
func (s service) RemoveKey(keyID string) error {
	return s.do(context.Background(), "remove", keyID, "", nil).Err
}

// Seal authorizes encryption with a new or existing key.
func (s service) Seal(ctx context.Context, keyID, reason string, plaintext []byte) ([]byte, error) {
	r := s.do(ctx, "seal", keyID, reason, plaintext)
	return r.Data, r.Err
}

// Open authorizes decryption with an existing key.
func (s service) Open(ctx context.Context, keyID, reason string, ciphertext []byte) ([]byte, error) {
	r := s.do(ctx, "open", keyID, reason, ciphertext)
	return r.Data, r.Err
}

// do waits for a correlated completion outside the UI context.
func (s service) do(ctx context.Context, action, keyID, reason string, data []byte) Result {
	if err := ctx.Err(); err != nil {
		return Result{Err: err}
	}
	alias, err := prepare(action, keyID, reason, data)
	if err != nil {
		return Result{Err: err}
	}
	id, pending := s.queue.begin()
	if pending == nil {
		return Result{Err: fyne.ErrBiometricsBusy}
	}
	if err := s.bridge.post(id, action, alias, reason, data); err != nil {
		s.queue.finish(id, Result{Err: err})
	}
	result := wait(ctx, pending)
	if result.Err == context.Canceled || result.Err == context.DeadlineExceeded {
		// Retire locally even if the activity is already gone.
		_ = s.bridge.post(id, "cancel", "", "", nil)
		s.queue.finish(id, result)
	}
	return result
}
