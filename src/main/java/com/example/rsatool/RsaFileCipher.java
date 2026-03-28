package com.example.rsatool;

import javax.crypto.Cipher;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.util.Arrays;

public class RsaFileCipher {
    private static final String TRANSFORMATION = "RSA/ECB/PKCS1Padding";
    private static final int RSA_PADDING_BYTES = 11;

    public void encryptFile(Path inputPath, Path outputPath, PublicKey publicKey) throws Exception {
        Cipher cipher = createCipher(Cipher.ENCRYPT_MODE, publicKey);
        int keySizeBytes = getKeySizeBytes(publicKey);
        try (InputStream inputStream = Files.newInputStream(inputPath);
             OutputStream outputStream = Files.newOutputStream(outputPath)) {
            processEncrypt(inputStream, outputStream, cipher, keySizeBytes - RSA_PADDING_BYTES);
        }
    }

    public void decryptFile(Path inputPath, Path outputPath, PrivateKey privateKey) throws Exception {
        Cipher cipher = createCipher(Cipher.DECRYPT_MODE, privateKey);
        int keySizeBytes = getKeySizeBytes(privateKey);
        try (InputStream inputStream = Files.newInputStream(inputPath);
             OutputStream outputStream = Files.newOutputStream(outputPath)) {
            processDecrypt(inputStream, outputStream, cipher, keySizeBytes);
        }
    }

    public byte[] encryptBytes(byte[] data, PublicKey publicKey) throws Exception {
        Cipher cipher = createCipher(Cipher.ENCRYPT_MODE, publicKey);
        int keySizeBytes = getKeySizeBytes(publicKey);
        try (InputStream inputStream = new ByteArrayInputStream(data);
             ByteArrayOutputStream outputStream = new ByteArrayOutputStream()) {
            processEncrypt(inputStream, outputStream, cipher, keySizeBytes - RSA_PADDING_BYTES);
            return outputStream.toByteArray();
        }
    }

    public byte[] decryptBytes(byte[] data, PrivateKey privateKey) throws Exception {
        Cipher cipher = createCipher(Cipher.DECRYPT_MODE, privateKey);
        int keySizeBytes = getKeySizeBytes(privateKey);
        try (InputStream inputStream = new ByteArrayInputStream(data);
             ByteArrayOutputStream outputStream = new ByteArrayOutputStream()) {
            processDecrypt(inputStream, outputStream, cipher, keySizeBytes);
            return outputStream.toByteArray();
        }
    }

    private Cipher createCipher(int mode, Key key) throws Exception {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, key);
        return cipher;
    }

    private void processEncrypt(InputStream inputStream, OutputStream outputStream, Cipher cipher, int inputBlockSize) throws Exception {
        byte[] buffer = new byte[inputBlockSize];
        while (true) {
            int read = inputStream.readNBytes(buffer, 0, inputBlockSize);
            if (read == 0) {
                break;
            }
            byte[] block = Arrays.copyOf(buffer, read);
            byte[] encrypted = cipher.doFinal(block);
            outputStream.write(encrypted);
        }
    }

    private void processDecrypt(InputStream inputStream, OutputStream outputStream, Cipher cipher, int inputBlockSize) throws Exception {
        byte[] buffer = new byte[inputBlockSize];
        while (true) {
            int read = inputStream.readNBytes(buffer, 0, inputBlockSize);
            if (read == 0) {
                break;
            }
            if (read != inputBlockSize) {
                throw new IllegalArgumentException("Invalid encrypted file size.");
            }
            byte[] decrypted = cipher.doFinal(buffer, 0, read);
            outputStream.write(decrypted);
        }
    }

    private int getKeySizeBytes(Key key) {
        return (((RSAKey) key).getModulus().bitLength() + 7) / 8;
    }
}
