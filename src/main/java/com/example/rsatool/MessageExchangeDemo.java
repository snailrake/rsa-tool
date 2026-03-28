package com.example.rsatool;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class MessageExchangeDemo {
    private static final int PREVIEW_LENGTH = 80;

    private final RsaFileCipher fileCipher = new RsaFileCipher();

    public void show() throws Exception {
        RsaKeyManager userAKeys = new RsaKeyManager();
        RsaKeyManager userBKeys = new RsaKeyManager();

        System.out.println();

        userAKeys.generateKeys();
        userBKeys.generateKeys();
        printLine(1, "UserA and UserB create key pairs.");

        String userAXml = userAKeys.exportPublicKeyToXml();
        String userBXml = userBKeys.exportPublicKeyToXml();
        printLine(2, "They exchange public XML files.");
        printValue("A xml", preview(singleLine(userAXml)));
        printValue("B xml", preview(singleLine(userBXml)));

        RsaKeyManager userAContact = new RsaKeyManager();
        RsaKeyManager userBContact = new RsaKeyManager();
        userAContact.importPublicKeyFromXml(userBXml);
        userBContact.importPublicKeyFromXml(userAXml);
        printLine(3, "They load the other public key.");

        printExchange(4, "UserA", "UserB", "Status report accepted.", userAContact, userBKeys);
        printExchange(5, "UserB", "UserA", "Archive uploaded successfully.", userBContact, userAKeys);
    }

    private void printExchange(
            int step,
            String sender,
            String receiver,
            String message,
            RsaKeyManager receiverPublicKeyHolder,
            RsaKeyManager receiverKeys
    ) throws Exception {
        byte[] encryptedMessage = fileCipher.encryptBytes(
                message.getBytes(StandardCharsets.UTF_8),
                receiverPublicKeyHolder.getPublicKey()
        );
        byte[] decryptedMessage = fileCipher.decryptBytes(encryptedMessage, receiverKeys.getPrivateKey());

        printLine(step, sender + " -> " + receiver);
        printValue("text", message);
        printValue("data", preview(Base64.getEncoder().encodeToString(encryptedMessage)));
        printValue("read", new String(decryptedMessage, StandardCharsets.UTF_8));
    }

    private void printLine(int number, String text) {
        System.out.println(number + ". " + text);
    }

    private void printValue(String label, String value) {
        System.out.println("   " + label + ": " + value);
    }

    private String singleLine(String value) {
        return value.replace(System.lineSeparator(), " ").replace('\n', ' ').replace('\r', ' ').trim();
    }

    private String preview(String value) {
        if (value.length() <= PREVIEW_LENGTH) {
            return value;
        }
        return value.substring(0, PREVIEW_LENGTH - 3) + "...";
    }
}
