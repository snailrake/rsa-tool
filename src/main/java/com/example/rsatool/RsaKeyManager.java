package com.example.rsatool;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;

public class RsaKeyManager {
    private static final int KEY_SIZE_BITS = 2048;

    private final RsaXmlKeyService xmlKeyService = new RsaXmlKeyService();
    private PublicKey publicKey;
    private PrivateKey privateKey;

    public void generateKeys() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(KEY_SIZE_BITS);
        KeyPair keyPair = generator.generateKeyPair();
        publicKey = keyPair.getPublic();
        privateKey = keyPair.getPrivate();
    }

    public String exportPublicKeyToXml() throws Exception {
        return xmlKeyService.publicKeyToXml(requirePublicKey());
    }

    public void exportPublicKey(Path path) throws Exception {
        String xml = exportPublicKeyToXml();
        Files.writeString(path, xml, StandardCharsets.UTF_8);
    }

    public String exportPrivateKeyToXml() throws Exception {
        return xmlKeyService.privateKeyToXml(requirePrivateKey());
    }

    public void exportPrivateKey(Path path) throws Exception {
        String xml = exportPrivateKeyToXml();
        Files.writeString(path, xml, StandardCharsets.UTF_8);
    }

    public void importPublicKeyFromXml(String xml) throws Exception {
        publicKey = xmlKeyService.publicKeyFromXml(xml);
    }

    public void importPublicKey(Path path) throws Exception {
        String xml = Files.readString(path, StandardCharsets.UTF_8);
        importPublicKeyFromXml(xml);
    }

    public void importPrivateKeyFromXml(String xml) throws Exception {
        KeyPair keyPair = xmlKeyService.keyPairFromPrivateXml(xml);
        publicKey = keyPair.getPublic();
        privateKey = keyPair.getPrivate();
    }

    public void importPrivateKey(Path path) throws Exception {
        String xml = Files.readString(path, StandardCharsets.UTF_8);
        importPrivateKeyFromXml(xml);
    }

    public boolean hasPublicKey() {
        return publicKey != null;
    }

    public boolean hasPrivateKey() {
        return privateKey != null;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    private PublicKey requirePublicKey() {
        if (publicKey == null) {
            throw new IllegalStateException("Public key is missing.");
        }
        return publicKey;
    }

    private PrivateKey requirePrivateKey() {
        if (privateKey == null) {
            throw new IllegalStateException("Private key is missing.");
        }
        return privateKey;
    }
}
