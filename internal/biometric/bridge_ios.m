#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include "_cgo_export.h"

// BiometricResult matches the shared nativeError codes.
typedef NS_ENUM(int, BiometricResult) {
    BiometricOK = 0,
    BiometricUnsupported = 1,
    BiometricUnavailable = 2,
    BiometricNotEnrolled = 3,
    BiometricLockedOut = 4,
    BiometricCanceled = 5,
    BiometricBusy = 6,
    BiometricKeyUnavailable = 7,
    BiometricInvalidCiphertext = 8,
};

// failure preserves specific authentication errors wrapped by Security.
// Authentication failure alone is not evidence of permanent invalidation.
static BiometricResult failure(NSError *error, BOOL opening) {
    // Apple's SecKeyAdaptors.m reports ECIES packet and GCM failures as
    // errSecParam. Only interpret it as a data error when opening user input.
    BOOL invalid = opening && [error.domain isEqualToString:NSOSStatusErrorDomain] &&
        (error.code == errSecParam || error.code == errSecDecode);
    for (; error; error = error.userInfo[NSUnderlyingErrorKey]) {
        if ([error.domain isEqualToString:LAErrorDomain]) {
            switch (error.code) {
                case LAErrorBiometryNotEnrolled: return BiometricNotEnrolled;
                case LAErrorBiometryLockout: return BiometricLockedOut;
                case LAErrorUserFallback:
                case LAErrorUserCancel:
                case LAErrorSystemCancel:
                case LAErrorAppCancel: return BiometricCanceled;
            }
        } else if ([error.domain isEqualToString:NSOSStatusErrorDomain]) {
            if (error.code == errSecUserCanceled) return BiometricCanceled;
            if (error.code == errSecItemNotFound) return BiometricKeyUnavailable;
        }
    }
    return invalid ? BiometricInvalidCiphertext : BiometricUnavailable;
}

// generate binds the private key to the current enrollment without a passcode alternative.
static SecKeyRef generate(NSData *tag, CFErrorRef *error) {
    SecAccessControlRef access = SecAccessControlCreateWithFlags(NULL,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryCurrentSet, error);
    if (!access) return NULL;
    NSDictionary *attributes = @{
        (id)kSecAttrKeyType: (id)kSecAttrKeyTypeECSECPrimeRandom,
        (id)kSecAttrKeySizeInBits: @256,
        (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
        (id)kSecPrivateKeyAttrs: @{
            (id)kSecAttrIsPermanent: @YES,
            (id)kSecAttrApplicationTag: tag,
            (id)kSecAttrAccessControl: (id)access,
        },
    };
    SecKeyRef key = SecKeyCreateRandomKey((CFDictionaryRef)attributes, error);
    CFRelease(access);
    return key;
}

// authorize evaluates the key's access control on the exact context we can
// invalidate. On iOS 15, invalidating a context supplied to SecItemCopyMatching
// alone can leave a Security-initiated prompt open. ECIES uses the private key
// for key exchange. Security still enforces the ACL during decryption.
static BiometricResult authorize(LAContext *context, SecAccessControlRef access) {
    if (!access) return BiometricUnavailable;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block BiometricResult result;
    // LocalAuthentication delivers its reply on a private queue. Only the
    // background worker waits, keeping cancellation independent of this call.
    [context evaluateAccessControl:access operation:LAAccessControlOperationUseKeyKeyExchange
                   localizedReason:context.localizedReason reply:^(BOOL success, NSError *error) {
        result = success ? BiometricOK : failure(error, NO);
        dispatch_semaphore_signal(done);
    }];
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    dispatch_release(done);
    return result;
}

// protect returns only native ECIES bytes with Fyne's version prefix.
// Seal proves the key is usable by decrypting its output under the same ACL
// as Open. Public-key encryption alone would silently bypass authentication.
static BiometricResult protect(NSDictionary *item, LAContext *context, BOOL seal, NSData *input, NSData **output) {
    SecKeyRef key = (SecKeyRef)item[(id)kSecValueRef];
    if (!key) return BiometricUnavailable;
    NSDictionary *attributes = [(NSDictionary *)SecKeyCopyAttributes(key) autorelease];
    if (!attributes) return BiometricUnavailable;
    if (![attributes[(id)kSecAttrTokenID] isEqual:(id)kSecAttrTokenIDSecureEnclave])
        return BiometricKeyUnavailable;

    SecKeyAlgorithm algorithm = kSecKeyAlgorithmECIESEncryptionStandardVariableIVX963SHA256AESGCM;
    if (!SecKeyIsAlgorithmSupported(key, kSecKeyOperationTypeDecrypt, algorithm))
        return BiometricUnavailable;

    CFErrorRef error = NULL;
    NSData *encrypted = nil;
    if (seal) {
        SecKeyRef publicKey = SecKeyCopyPublicKey(key);
        if (!publicKey) return BiometricUnavailable;
        BOOL supported = SecKeyIsAlgorithmSupported(publicKey, kSecKeyOperationTypeEncrypt, algorithm);
        if (supported) {
            encrypted = [(NSData *)SecKeyCreateEncryptedData(publicKey, algorithm, (CFDataRef)input, &error) autorelease];
        }
        CFRelease(publicKey);
        if (!supported) return BiometricUnavailable;
        if (!encrypted) return failure([(NSError *)error autorelease], NO);
    } else {
        // prepare already checked the single supported version and minimum length.
        encrypted = [input subdataWithRange:NSMakeRange(1, input.length - 1)];
    }

    BiometricResult authorization = authorize(context, (SecAccessControlRef)item[(id)kSecAttrAccessControl]);
    if (authorization != BiometricOK) return authorization;
    NSData *plain = [(NSData *)SecKeyCreateDecryptedData(key, algorithm, (CFDataRef)encrypted, &error) autorelease];
    if (!plain) return failure([(NSError *)error autorelease], !seal);
    if (seal) {
        if (![plain isEqualToData:input]) return BiometricUnavailable;
        uint8_t version = 1;
        NSMutableData *sealed = [NSMutableData dataWithBytes:&version length:1];
        [sealed appendData:encrypted];
        *output = sealed;
    } else {
        *output = plain;
    }
    return BiometricOK;
}

// perform runs on a worker. Removal must work even without enrolled biometrics.
static BiometricResult perform(LAContext *context, NSString *action, NSData *tag, NSData *input, NSData **output) {
    NSMutableDictionary *query = [NSMutableDictionary dictionaryWithDictionary:@{
        (id)kSecClass: (id)kSecClassKey,
        (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate,
        (id)kSecAttrKeyType: (id)kSecAttrKeyTypeECSECPrimeRandom,
        (id)kSecAttrApplicationTag: tag,
        (id)kSecUseAuthenticationContext: context,
    }];
    if ([action isEqualToString:@"remove"]) {
        context.interactionNotAllowed = YES;
        OSStatus status = SecItemDelete((CFDictionaryRef)query);
        return status == errSecSuccess || status == errSecItemNotFound ? BiometricOK : BiometricUnavailable;
    }

    NSError *error = nil;
    if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error])
        return failure(error, NO);
    if (context.biometryType == LABiometryTypeFaceID) {
        id usage = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"NSFaceIDUsageDescription"];
        if (![usage isKindOfClass:[NSString class]] || ![usage length]) return BiometricUnavailable;
    }
    if ([action isEqualToString:@"check"]) return BiometricOK;

    BOOL seal = [action isEqualToString:@"seal"];
    query[(id)kSecReturnRef] = @YES;
    query[(id)kSecReturnAttributes] = @YES;
    CFDictionaryRef item = NULL;
    OSStatus status = SecItemCopyMatching((CFDictionaryRef)query, (CFTypeRef *)&item);
    if (status == errSecItemNotFound && seal) {
        CFErrorRef creationError = NULL;
        SecKeyRef key = generate(tag, &creationError);
        if (!key) return failure([(NSError *)creationError autorelease], NO);
        // Retrieve again so Security uses this request's cancelable context.
        CFRelease(key);
        status = SecItemCopyMatching((CFDictionaryRef)query, (CFTypeRef *)&item);
    }
    if (status != errSecSuccess)
        return failure([NSError errorWithDomain:NSOSStatusErrorDomain code:status userInfo:nil], NO);
    BiometricResult result = protect((NSDictionary *)item, context, seal, input, output);
    CFRelease(item);
    // Security can collapse lockout into a generic authentication failure.
    // Recheck availability without prompting or inferring key invalidation.
    if (result == BiometricUnavailable &&
        ![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error])
        return failure(error, NO);
    return result;
}

// biometricPost copies borrowed Go input before dispatch. The block retains
// the context until Security returns, even if Go has already canceled.
// Keep the native slot occupied during cancellation to serialize key changes.
int biometricPost(int64_t id, const char *action, const char *alias, const char *reason,
                  size_t length, void *data, size_t size) {
    static LAContext *active;
    static int64_t activeID;
    @autoreleasepool {
        if (@available(iOS 15.0, *)) {
            @synchronized ([LAContext class]) {
                if (!strcmp(action, "cancel")) {
                    if (activeID == id) [active invalidate];
                    return BiometricOK;
                }
                if (active) return BiometricBusy;
                LAContext *context = [[[LAContext alloc] init] autorelease];
                context.localizedFallbackTitle = @"";
                if (length) {
                    NSString *title = [[[NSString alloc] initWithBytes:reason length:length
                                                            encoding:NSUTF8StringEncoding] autorelease];
                    if (!title.length) return BiometricUnavailable;
                    context.localizedReason = title;
                }
                NSString *operation = [NSString stringWithUTF8String:action];
                NSData *tag = [NSData dataWithBytes:alias length:strlen(alias)];
                NSData *input = [NSData dataWithBytes:data length:size];
                active = context;
                activeID = id;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    @autoreleasepool {
                        NSData *output = nil;
                        BiometricResult result = perform(context, operation, tag, input, &output);
                        @synchronized ([LAContext class]) {
                            active = nil;
                        }
                        biometricComplete(id, result, (void *)output.bytes, output.length);
                    }
                });
                return BiometricOK;
            }
        }
        return BiometricUnsupported;
    }
}
