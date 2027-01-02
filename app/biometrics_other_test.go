//go:build !android && !ios

package app

import (
	"testing"

	"fyne.io/fyne/v2"
	fynetest "fyne.io/fyne/v2/test"
)

// TestBiometricsUnsupported checks production apps on platforms without a native service.
func TestBiometricsUnsupported(t *testing.T) {
	previous := fyne.CurrentApp()
	defer fyne.SetCurrentApp(previous)
	production := newAppWithDriver(fynetest.NewDriver(), fynetest.NewClipboard(), "io.fyne.test")
	defer production.Quit()
	assertUnsupportedBiometrics(t, production.Biometrics())
}
