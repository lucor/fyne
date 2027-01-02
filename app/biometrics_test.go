package app

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/internal/biometric"
	fynetest "fyne.io/fyne/v2/test"
)

// TestBiometricsService checks that the app returns its configured service.
func TestBiometricsService(t *testing.T) {
	service := &biometric.Unsupported{}
	a := &fyneApp{biometrics: service}
	require.Same(t, service, a.Biometrics())
}

// TestBiometricsProductionService checks that production apps use the platform service.
func TestBiometricsProductionService(t *testing.T) {
	previous := fyne.CurrentApp()
	defer fyne.SetCurrentApp(previous)
	production := newAppWithDriver(fynetest.NewDriver(), fynetest.NewClipboard(), "io.fyne.test")
	defer production.Quit()
	require.IsType(t, biometric.New(), production.Biometrics())
}

// TestBiometricsTestAppUnsupported checks that test apps can run without native prompts.
func TestBiometricsTestAppUnsupported(t *testing.T) {
	previous := fyne.CurrentApp()
	defer fyne.SetCurrentApp(previous)
	a := fynetest.NewApp()
	defer a.Quit()
	assertUnsupportedBiometrics(t, a.Biometrics())
}

// assertUnsupportedBiometrics checks the full unsupported service contract.
func assertUnsupportedBiometrics(t *testing.T, service fyne.Biometrics) {
	t.Helper()
	require.NotNil(t, service)
	require.ErrorIs(t, service.Check(), fyne.ErrBiometricsUnsupported)
	require.ErrorIs(t, service.RemoveKey("sample"), fyne.ErrBiometricsUnsupported)
	data, err := service.Seal(context.Background(), "sample", "Protect sample", []byte("example"))
	require.Nil(t, data)
	require.ErrorIs(t, err, fyne.ErrBiometricsUnsupported)
	data, err = service.Open(context.Background(), "sample", "Read sample", nil)
	require.Nil(t, data)
	require.ErrorIs(t, err, fyne.ErrBiometricsUnsupported)
}
