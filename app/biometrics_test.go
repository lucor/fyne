//go:build !android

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

// TestBiometricsUnsupported checks production and test app behavior.
func TestBiometricsUnsupported(t *testing.T) {
	previous := fyne.CurrentApp()
	defer fyne.SetCurrentApp(previous)
	production := newAppWithDriver(fynetest.NewDriver(), fynetest.NewClipboard(), "io.fyne.test")
	defer production.Quit()
	a := fynetest.NewApp()
	defer a.Quit()
	for _, app := range []fyne.App{production, a} {
		service := app.Biometrics()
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
}
