#include <jni.h>
#include "_cgo_export.h"

// biometricPost returns zero for dispatch or a native error code.
int biometricPost(uintptr_t raw, uintptr_t activity, int64_t id, const char *action, const char *alias,
        uint16_t *reason, int n, uint16_t *label, int m, void *data, int size) {
    JNIEnv *env = (JNIEnv *)raw;
    if (!activity) return 2;
    jclass cls = (*env)->GetObjectClass(env, (jobject)activity);
    if (!cls) goto failed;
    jmethodID method = (*env)->GetMethodID(env, cls, "biometric", "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;[B)I");
    if (!method) goto failed;
    jstring name = (*env)->NewStringUTF(env, action);
    if (!name) goto failed;
    jstring key = (*env)->NewStringUTF(env, alias);
    if (!key) goto failed;
    jstring title = (*env)->NewString(env, reason, n);
    if (!title) goto failed;
    jstring cancel = (*env)->NewString(env, label, m);
    if (!cancel) goto failed;
    jbyteArray input = (*env)->NewByteArray(env, size);
    if (!input) goto failed;
    if (size) (*env)->SetByteArrayRegion(env, input, 0, size, data);
    if ((*env)->ExceptionCheck(env)) goto failed;
    jint ok = (*env)->CallIntMethod(env, (jobject)activity, method, (jlong)id, name, key, title, cancel, input);
    if (!(*env)->ExceptionCheck(env)) return ok;
failed:
    (*env)->ExceptionClear(env);
    return 2;
}

// Java_org_golang_app_Biometric_complete borrows result storage for the Go copy.
JNIEXPORT void JNICALL Java_org_golang_app_Biometric_complete(JNIEnv *env, jclass cls, jlong id,
        jint code, jbyteArray output) {
    jsize size = output ? (*env)->GetArrayLength(env, output) : 0;
    jbyte *bytes = size ? (*env)->GetByteArrayElements(env, output, NULL) : NULL;
    if (size && !bytes) {
        (*env)->ExceptionClear(env);
        biometricComplete(id, 2, NULL, 0);
        return;
    }
    biometricComplete(id, code, bytes, size);
    if (bytes) (*env)->ReleaseByteArrayElements(env, output, bytes, JNI_ABORT);
}
