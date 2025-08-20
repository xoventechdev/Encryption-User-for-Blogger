package dev.xoventech.encryptionuser;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.select.Elements;
import org.json.JSONObject;
import org.json.JSONException;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import android.util.Base64;

public final class SecureFetcher {

    // ---- Threading ----
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    // ---- Crypto params (same as before) ----
    private static final String CIPHER_TRANSFORM = "AES/CBC/PKCS5Padding";
    private static final String KDF_ALGO = "PBKDF2WithHmacSHA256";
    private static final int IV_LENGTH = 16;
    private static final int ITERATIONS = 10_000;
    private static final int KEY_LEN = 256;
    // NOTE: For production, prefer random salt stored alongside ciphertext.
    private static final byte[] FIXED_SALT =
            "fixed_salt_123456".getBytes(StandardCharsets.UTF_8);

    private SecureFetcher() { /* no instances */ }

    // ===== Callback & Error types =====
    public interface Callback {
        void onSuccess(JSONObject json);
        void onError(FetchError error);
    }

    public static class FetchError {
        public final String message;
        public final Type type;
        public final Throwable cause;

        public enum Type {
            VALIDATION,   // bad input (empty url/key, wrong scheme)
            NETWORK,      // connection / timeout / DNS / HTTP errors
            PARSE,        // content missing / unexpected HTML / JSON invalid
            CRYPTO,       // decrypt failed (bad key / corrupt data)
            UNKNOWN       // anything else
        }

        public FetchError(Type type, String message, Throwable cause) {
            this.type = type;
            this.message = message;
            this.cause = cause;
        }

        @Override public String toString() { return type + ": " + message; }
    }

    // ===== Public API =====
    public static void fetchAndDecrypt(Context ctx, String url, String secretKey, Callback cb) {
        // Basic validation on main thread
        if (url == null || url.trim().isEmpty() || secretKey == null || secretKey.trim().isEmpty()) {
            postError(cb, new FetchError(FetchError.Type.VALIDATION,
                    "Enter both URL and secret key", null));
            return;
        }
        if (!url.startsWith("http")) {
            postError(cb, new FetchError(FetchError.Type.VALIDATION,
                    "Invalid URL (must start with http/https)", null));
            return;
        }

        EXECUTOR.execute(() -> {
            try {
                // 1) Fetch
                Document doc = Jsoup.connect(url).get();

                // 2) Extract Blogger post-body content
                Elements body = doc.select("div.post-body.entry-content");
                if (body.isEmpty()) throw new IllegalStateException("No content found in post-body");
                String content = body.first().text();
                if (TextUtils.isEmpty(content)) throw new IllegalStateException("Empty content in post-body");

                // 3) Decrypt -> plaintext JSON
                String plaintext = decrypt(content, secretKey);

                // 4) Parse JSON (minimal change)
                JSONObject json = new JSONObject(plaintext);

                // 5) Success on main
                MAIN.post(() -> { if (cb != null) cb.onSuccess(json); });

            } catch (javax.crypto.BadPaddingException e) { // covers AEADBadTagException too
                postError(cb, new FetchError(FetchError.Type.CRYPTO,
                        "Decryption failed (check secret key or data).", e));
            } catch (org.jsoup.HttpStatusException
                     | java.net.SocketTimeoutException
                     | java.net.UnknownHostException e) {
                postError(cb, new FetchError(FetchError.Type.NETWORK,
                        "Network error while fetching content.", e));
            } catch (IllegalStateException | JSONException e) {
                // treat JSON parse as PARSE errors as well
                postError(cb, new FetchError(FetchError.Type.PARSE, safeMessage(e), e));
            } catch (Exception e) {
                postError(cb, new FetchError(FetchError.Type.UNKNOWN, safeMessage(e), e));
            }
        });
    }

    // ===== Internal helpers =====
    private static void postError(Callback cb, FetchError err) {
        if (cb == null) return;
        MAIN.post(() -> cb.onError(err));
    }

    private static String safeMessage(Exception e) {
        String m = e.getMessage();
        return (m == null || m.trim().isEmpty()) ? e.getClass().getSimpleName() : m;
    }

    // Base64([IV||CIPHERTEXT]) decrypt with PBKDF2 key derivation
    private static String decrypt(String encryptedInput, String secretKey) throws Exception {
        byte[] combined = Base64.decode(encryptedInput, Base64.DEFAULT);
        if (combined == null || combined.length <= IV_LENGTH) {
            throw new IllegalArgumentException("Invalid encrypted data");
        }

        byte[] iv = new byte[IV_LENGTH];
        byte[] ciphertext = new byte[combined.length - IV_LENGTH];
        System.arraycopy(combined, 0, iv, 0, IV_LENGTH);
        System.arraycopy(combined, IV_LENGTH, ciphertext, 0, ciphertext.length);

        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        SecretKey aesKey = deriveKey(secretKey);

        Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORM);
        cipher.init(Cipher.DECRYPT_MODE, aesKey, ivSpec);
        byte[] decrypted = cipher.doFinal(ciphertext);
        return new String(decrypted, StandardCharsets.UTF_8);
    }

    private static SecretKey deriveKey(String secretKey) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(secretKey.toCharArray(), FIXED_SALT, ITERATIONS, KEY_LEN);
        SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGO);
        byte[] key = factory.generateSecret(spec).getEncoded();
        return new SecretKeySpec(key, "AES");
    }
}
