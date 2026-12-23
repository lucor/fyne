package fyne_test

import (
	"context"

	"fyne.io/fyne/v2"
)

// ExampleBiometrics assumes a running Fyne app. Run it outside the Fyne UI context.
func ExampleBiometrics() {
	service := fyne.CurrentApp().Biometrics()
	ctx := context.Background()
	if err := service.Check(); err != nil {
		return
	}
	sealed, err := service.Seal(ctx, "demo", "Protect example", []byte("sample"))
	if err != nil {
		return
	}
	// The application can store sealed for later use.
	_, err = service.Open(ctx, "demo", "Read example", sealed)
	if err != nil {
		return
	}
}
