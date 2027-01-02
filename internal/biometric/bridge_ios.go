package biometric

/*
#cgo LDFLAGS: -framework Foundation -framework Security -framework LocalAuthentication
#include <stdint.h>
#include <stdlib.h>
int biometricPost(int64_t id, const char *action, const char *alias, const char *reason, size_t length, void *data, size_t size);
*/
import "C"

import (
	"bytes"
	"unsafe"
)

// queue shares the prompt slot across all iOS app instances.
var queue requests

// New returns the iOS biometric service.
func New() service {
	return service{
		queue:  &queue,
		bridge: iosBridge{},
	}
}

// iosBridge dispatches requests to Security and LocalAuthentication.
type iosBridge struct{}

// post lends input to Objective-C only until it has copied the request.
func (iosBridge) post(id int64, action, alias, reason string, data []byte) error {
	name := C.CString(action)
	defer C.free(unsafe.Pointer(name))
	key := C.CString(alias)
	defer C.free(unsafe.Pointer(key))
	return nativeError(int(C.biometricPost(C.int64_t(id), name, key,
		(*C.char)(unsafe.Pointer(unsafe.StringData(reason))), C.size_t(len(reason)),
		unsafe.Pointer(unsafe.SliceData(data)), C.size_t(len(data)))))
}

// biometricComplete copies the result before the worker drains its autorelease pool.
//
//export biometricComplete
func biometricComplete(id C.int64_t, code C.int, data unsafe.Pointer, size C.size_t) {
	result := Result{Err: nativeError(int(code))}
	if result.Err == nil && data != nil {
		// Native ECIES overhead can take the result past C.GoBytes' signed int limit.
		result.Data = bytes.Clone(unsafe.Slice((*byte)(data), size))
	}
	queue.finish(int64(id), result)
}
