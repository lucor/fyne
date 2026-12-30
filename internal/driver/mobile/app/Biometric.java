package org.golang.app;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;

import java.security.KeyStore;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

import static android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG;

// Biometric owns one auth-per-use cipher on the main thread, starting at API 30.
final class Biometric extends BiometricPrompt.AuthenticationCallback {
    // OK marks a successful completion.
    private static final int OK = 0;
    // UNAVAILABLE covers unavailable services and unexpected errors.
    private static final int UNAVAILABLE = 2;
    // NOT_ENROLLED indicates missing strong biometric enrollment.
    private static final int NOT_ENROLLED = 3;
    // LOCKED_OUT covers temporary and permanent biometric lockouts.
    private static final int LOCKED_OUT = 4;
    // CANCELED marks a prompt dismissed by the user or system.
    private static final int CANCELED = 5;
    // BUSY rejects overlapping native operations.
    private static final int BUSY = 6;
    // KEY_UNAVAILABLE covers absent, invalidated and unsuitable keys.
    private static final int KEY_UNAVAILABLE = 7;
    // INVALID_CIPHERTEXT marks malformed or unauthentic data.
    private static final int INVALID_CIPHERTEXT = 8;
    // VERSION identifies the authenticated header preceding the nonce.
    private static final byte VERSION = 1;
    // IV_BYTES is the length of the Keystore GCM nonce prefixed to each sealed value.
    private static final int IV_BYTES = 12;
    // TAG_BITS selects a full GCM authentication tag.
    private static final int TAG_BITS = 128;

    private static Biometric active;
    private final Activity owner;
    private final long id;
    private final boolean seal;
    private final byte[] data;
    private final CancellationSignal signal = new CancellationSignal();
    private Cipher cipher;

    // complete delivers one terminal result. A zero code indicates success.
    private static native void complete(long id, int error, byte[] output);

    // Biometric retains the input only for the lifetime of the prompt.
    private Biometric(Activity owner, long id, boolean seal, byte[] data) {
        this.owner = owner;
        this.id = id;
        this.seal = seal;
        this.data = data;
    }

    // request serializes key management with prompts, including across activity recreation.
    static void request(Activity owner, long id, String action, String alias,
            String reason, String label, byte[] data) {
        if ("cancel".equals(action)) {
            if (active != null && active.id == id) {
                active.cancel();
            }
            return;
        }
        if (active != null) {
            complete(id, BUSY, null);
            return;
        }
        if (owner.isDestroyed() || owner.isFinishing()) {
            complete(id, CANCELED, null);
            return;
        }
        active = new Biometric(owner, id, "seal".equals(action), data);
        active.start(action, alias, reason, label);
    }

    // destroy ignores teardown of an older activity after a new prompt starts.
    static void destroy(Activity owner) {
        if (active != null && active.owner == owner) {
            active.cancel();
        }
    }

    // cancel retires the request before the platform can deliver another callback.
    private void cancel() {
        finish(CANCELED, null);
        signal.cancel();
    }

    // finish discards callbacks from retired prompts.
    private void finish(int error, byte[] output) {
        if (active == this) {
            active = null;
            complete(id, error, output);
        }
    }

    // generate prefers StrongBox for new keys and uses the same biometric policy on fallback.
    private static SecretKey generate(String alias, boolean preferStrongBox) throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true);
        if (preferStrongBox) {
            try {
                generator.init(spec.setIsStrongBoxBacked(true).build());
                return generator.generateKey();
            } catch (StrongBoxUnavailableException e) {
                // The default Keystore key still has to pass inspect before use.
                spec.setIsStrongBoxBacked(false);
            }
        }
        generator.init(spec.build());
        return generator.generateKey();
    }

    // inspect requires a generated Keystore key with hardware-enforced per-use authentication.
    private static boolean inspect(SecretKey key) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyInfo info = (KeyInfo) factory.getKeySpec(key, KeyInfo.class);
        boolean hardware;
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            int level = info.getSecurityLevel();
            hardware = level == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
                    || level == KeyProperties.SECURITY_LEVEL_STRONGBOX;
        } else {
            hardware = info.isInsideSecureHardware();
        }
        // KeyInfo documents -1 for per-use authentication. On API 31 and 35,
        // Keystore2 leaves the timeout at zero when KM_TAG_AUTH_TIMEOUT is absent.
        // The checks below still require hardware-enforced strong biometric authentication.
        // https://android.googlesource.com/platform/prebuilts/fullsdk/sources/android-31/+/refs/heads/main/android/security/keystore2/AndroidKeyStoreSecretKeyFactorySpi.java
        // https://android.googlesource.com/platform/prebuilts/fullsdk/sources/+/refs/heads/androidx-asynclayoutinflater-release/android-35/android/security/keystore2/AndroidKeyStoreSecretKeyFactorySpi.java
        int authTimeout = info.getUserAuthenticationValidityDurationSeconds();
        return hardware && key.getEncoded() == null
                && KeyProperties.KEY_ALGORITHM_AES.equals(key.getAlgorithm())
                && info.getOrigin() == KeyProperties.ORIGIN_GENERATED
                && info.getKeySize() == 256
                && info.getPurposes() == (KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                && java.util.Arrays.equals(info.getBlockModes(), new String[]{KeyProperties.BLOCK_MODE_GCM})
                && java.util.Arrays.equals(info.getEncryptionPaddings(), new String[]{KeyProperties.ENCRYPTION_PADDING_NONE})
                && info.isUserAuthenticationRequired()
                && (authTimeout == -1 || authTimeout == 0)
                && info.getUserAuthenticationType() == KeyProperties.AUTH_BIOMETRIC_STRONG
                && info.isUserAuthenticationRequirementEnforcedBySecureHardware()
                && info.isInvalidatedByBiometricEnrollment();
    }

    // start allows removal even after enrollment loss. Only sealing can create a key.
    private void start(String action, String alias, String reason, String label) {
        try {
            KeyStore store = null;
            boolean exists = false;
            if (!"check".equals(action)) {
                store = KeyStore.getInstance("AndroidKeyStore");
                store.load(null);
                exists = store.containsAlias(alias);
            }
            if ("remove".equals(action)) {
                if (exists) {
                    store.deleteEntry(alias);
                }
                finish(OK, null);
                return;
            }
            if ("open".equals(action) && !exists) {
                finish(KEY_UNAVAILABLE, null);
                return;
            }
            if (owner.checkSelfPermission(android.Manifest.permission.USE_BIOMETRIC)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                finish(UNAVAILABLE, null);
                return;
            }
            BiometricManager manager = owner.getSystemService(BiometricManager.class);
            int status = manager.canAuthenticate(BIOMETRIC_STRONG);
            if (status != BiometricManager.BIOMETRIC_SUCCESS) {
                finish(status == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED
                        ? NOT_ENROLLED : UNAVAILABLE, null);
                return;
            }
            if ("check".equals(action)) {
                finish(OK, null);
                return;
            }
            SecretKey key;
            if (exists) {
                java.security.Key existing = store.getKey(alias, null);
                if (!(existing instanceof SecretKey)) {
                    finish(KEY_UNAVAILABLE, null);
                    return;
                }
                key = (SecretKey) existing;
            } else if (seal) {
                key = generate(alias, owner.getPackageManager()
                        .hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE));
            } else {
                finish(KEY_UNAVAILABLE, null);
                return;
            }
            if (!inspect(key)) {
                finish(KEY_UNAVAILABLE, null);
                return;
            }
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            if (seal) {
                cipher.init(Cipher.ENCRYPT_MODE, key);
                if (cipher.getIV().length != IV_BYTES) {
                    finish(UNAVAILABLE, null);
                    return;
                }
            } else {
                if (data.length < 1 + IV_BYTES + TAG_BITS / 8 || data[0] != VERSION) {
                    finish(INVALID_CIPHERTEXT, null);
                    return;
                }
                cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, data, 1, IV_BYTES));
            }
            BiometricPrompt prompt = new BiometricPrompt.Builder(owner)
                    .setTitle(reason)
                    .setAllowedAuthenticators(BIOMETRIC_STRONG)
                    .setNegativeButton(label, owner.getMainExecutor(), new android.content.DialogInterface.OnClickListener() {
                        // onClick cancels only the prompt that owns this button.
                        public void onClick(android.content.DialogInterface dialog, int which) {
                            cancel();
                        }
                    }).build();
            prompt.authenticate(new BiometricPrompt.CryptoObject(cipher), signal, owner.getMainExecutor(), this);
        } catch (KeyPermanentlyInvalidatedException | java.security.UnrecoverableKeyException
                | java.security.spec.InvalidKeySpecException e) {
            finish(KEY_UNAVAILABLE, null);
        } catch (Exception e) {
            finish(UNAVAILABLE, null);
        }
    }

    // onAuthenticationFailed leaves the prompt open for another attempt.
    @Override public void onAuthenticationFailed() {}

    // onAuthenticationError ends the request even if no sample was captured.
    @Override public void onAuthenticationError(int code, CharSequence message) {
        switch (code) {
            case BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED:
            case BiometricPrompt.BIOMETRIC_ERROR_CANCELED:
                finish(CANCELED, null);
                break;
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT:
            case BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT:
                finish(LOCKED_OUT, null);
                break;
            case BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS:
                finish(NOT_ENROLLED, null);
                break;
            default:
                finish(UNAVAILABLE, null);
        }
    }

    // onAuthenticationSucceeded accepts only the cipher supplied to this prompt.
    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
        if (active != this) {
            return;
        }
        try {
            Cipher authorized = result.getCryptoObject().getCipher();
            if (authorized != cipher) {
                finish(UNAVAILABLE, null);
                return;
            }
            authorized.updateAAD(new byte[]{VERSION});
            if (seal) {
                byte[] encrypted = authorized.doFinal(data);
                byte[] out = new byte[1 + IV_BYTES + encrypted.length];
                out[0] = VERSION;
                System.arraycopy(authorized.getIV(), 0, out, 1, IV_BYTES);
                System.arraycopy(encrypted, 0, out, 1 + IV_BYTES, encrypted.length);
                finish(OK, out);
            } else {
                finish(OK, authorized.doFinal(data, 1 + IV_BYTES, data.length - 1 - IV_BYTES));
            }
        } catch (AEADBadTagException e) {
            finish(INVALID_CIPHERTEXT, null);
        } catch (Exception e) {
            finish(UNAVAILABLE, null);
        }
    }
}
