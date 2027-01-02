package biometric

/*
#include <stdint.h>
int biometricPost(uintptr_t env, uintptr_t activity, int64_t id, const char *action, const char *alias, uint16_t *reason, int n, uint16_t *label, int m, void *data, int size);
#include <stdlib.h>
*/
import "C"

import (
	"unicode/utf16"
	"unsafe"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/internal/driver/mobile/app"
	"fyne.io/fyne/v2/lang"
)

// queue serializes operations across all Android activities.
var queue requests

// New returns the Android biometric service.
func New() service {
	return service{
		queue:  &queue,
		bridge: jniBridge{},
	}
}

// jniBridge posts requests to the current Android activity.
type jniBridge struct{}

// post copies input while attached to the JVM. Only ASCII uses JNI modified UTF-8.
func (jniBridge) post(id int64, action, alias, reason string, data []byte) error {
	name := C.CString(action)
	defer C.free(unsafe.Pointer(name))
	key := C.CString(alias)
	defer C.free(unsafe.Pointer(key))
	title := utf16.Encode([]rune(reason))
	var label []uint16
	if reason != "" {
		label = utf16.Encode([]rune(lang.L("Cancel")))
	}
	var status C.int
	// dispatch uses the activity's class loader through its instance method.
	dispatch := func(_, env, activity uintptr) error {
		status = C.biometricPost(C.uintptr_t(env), C.uintptr_t(activity), C.int64_t(id), name, key,
			(*C.uint16_t)(unsafe.Pointer(unsafe.SliceData(title))), C.int(len(title)),
			(*C.uint16_t)(unsafe.Pointer(unsafe.SliceData(label))), C.int(len(label)),
			unsafe.Pointer(unsafe.SliceData(data)), C.int(len(data)))

		return nil
	}
	if err := app.RunOnJVM(dispatch); err != nil {
		return fyne.ErrBiometricsUnavailable
	}
	return nativeError(int(status))
}

// biometricComplete copies JNI-owned buffers before returning to Android.
//
//export biometricComplete
func biometricComplete(id C.int64_t, code C.int, data unsafe.Pointer, size C.int) {
	result := Result{Err: nativeError(int(code))}
	if result.Err == nil && data != nil {
		result.Data = C.GoBytes(data, size)
	}
	queue.finish(int64(id), result)
}
