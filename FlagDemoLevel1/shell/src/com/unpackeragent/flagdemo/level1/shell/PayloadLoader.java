package com.unpackeragent.flagdemo.level1.shell;

import android.content.pm.ApplicationInfo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import dalvik.system.DexClassLoader;

/**
 * 从 APK 的 assets/payload.bin 读取加密 Dex，解密落地到应用私有目录后用 DexClassLoader 加载。
 */
final class PayloadLoader {
    private static final byte[] MAGIC = {'F', 'D', 'X', '1'};
    private static final int VERSION = 1;
    private static final int NONCE_SIZE = 12;
    private static final int HEADER_SIZE = MAGIC.length + 1 + NONCE_SIZE;
    private static final int GCM_TAG_BITS = 128;
    private static final String DEX_FILE_NAME = "payload.dex";
    private static final String OPTIMIZED_DIR_NAME = "dex_opt";

    private static ClassLoader payloadClassLoader;

    private PayloadLoader() {
    }

    static synchronized ClassLoader load(ClassLoader parent, ApplicationInfo applicationInfo) {
        if (payloadClassLoader != null) {
            return payloadClassLoader;
        }
        byte[] payload = readPayload(applicationInfo.sourceDir);
        byte[] dex = decrypt(payload);
        File dexFile = writeDex(applicationInfo.dataDir, dex);
        File optimizedDir = new File(applicationInfo.dataDir, OPTIMIZED_DIR_NAME);
        if (!optimizedDir.isDirectory() && !optimizedDir.mkdirs()) {
            throw new IllegalStateException("Failed to create optimized directory");
        }
        payloadClassLoader = new DexClassLoader(
                dexFile.getAbsolutePath(),
                optimizedDir.getAbsolutePath(),
                null,
                parent);
        return payloadClassLoader;
    }

    private static File writeDex(String dataDir, byte[] dex) {
        File dexFile = new File(dataDir, DEX_FILE_NAME);
        try {
            if (dexFile.exists() && !dexFile.delete()) {
                throw new IOException("Failed to delete old dex: " + dexFile);
            }
            try (FileOutputStream out = new FileOutputStream(dexFile)) {
                out.write(dex);
            }
            // Android 14+ 要求动态加载的代码文件必须只读
            if (!dexFile.setReadOnly()) {
                throw new IOException("Failed to make dex read-only: " + dexFile);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to write payload dex", e);
        }
        return dexFile;
    }

    private static byte[] readPayload(String apkPath) {
        try (ZipFile zip = new ZipFile(new File(apkPath))) {
            ZipEntry entry = zip.getEntry("assets/" + PayloadConfig.PAYLOAD_ASSET);
            if (entry == null) {
                throw new IllegalStateException("Missing payload asset");
            }
            try (InputStream in = zip.getInputStream(entry)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    out.write(buffer, 0, read);
                }
                return out.toByteArray();
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read payload", e);
        }
    }

    private static byte[] decrypt(byte[] payload) {
        if (payload.length < HEADER_SIZE + 16) {
            throw new IllegalStateException("Payload too small");
        }
        for (int i = 0; i < MAGIC.length; i++) {
            if (payload[i] != MAGIC[i]) {
                throw new IllegalStateException("Bad payload magic");
            }
        }
        if ((payload[MAGIC.length] & 0xff) != VERSION) {
            throw new IllegalStateException("Unsupported payload version");
        }
        byte[] nonce = Arrays.copyOfRange(payload, MAGIC.length + 1, HEADER_SIZE);
        byte[] ciphertext = Arrays.copyOfRange(payload, HEADER_SIZE, payload.length);
        try {
            byte[] key = MessageDigest.getInstance("SHA-256")
                    .digest(PayloadConfig.KEY_SEED.getBytes(StandardCharsets.UTF_8));
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, nonce));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to decrypt payload", e);
        }
    }
}
