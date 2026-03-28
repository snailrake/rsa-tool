package com.example.rsatool;

import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Scanner;

public class Main {
    private final Scanner scanner = new Scanner(System.in);
    private final RsaKeyManager keyManager = new RsaKeyManager();
    private final RsaFileCipher fileCipher = new RsaFileCipher();
    private final MessageExchangeDemo messageExchangeDemo = new MessageExchangeDemo();

    public static void main(String[] args) {
        new Main().run();
    }

    private void run() {
        while (true) {
            printMenu();
            if (!scanner.hasNextLine()) {
                return;
            }
            String choice = scanner.nextLine().trim();
            if ("0".equals(choice)) {
                return;
            }
            handleChoice(choice);
        }
    }

    private void printMenu() {
        System.out.println();
        System.out.println("1 - Generate RSA keys");
        System.out.println("2 - Export public key to XML");
        System.out.println("3 - Export private key to XML");
        System.out.println("4 - Import public key from XML");
        System.out.println("5 - Import private key from XML");
        System.out.println("6 - Encrypt file with public key");
        System.out.println("7 - Decrypt file with private key");
        System.out.println("8 - Exchange messages");
        System.out.println("0 - Exit");
        System.out.print("Action: ");
    }

    private void handleChoice(String choice) {
        try {
            switch (choice) {
                case "1" -> generateKeys();
                case "2" -> exportPublicKey();
                case "3" -> exportPrivateKey();
                case "4" -> importPublicKey();
                case "5" -> importPrivateKey();
                case "6" -> encryptFile();
                case "7" -> decryptFile();
                case "8" -> showMessageExchange();
                default -> System.out.println("Unknown command.");
            }
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }

    private void generateKeys() throws GeneralSecurityException {
        keyManager.generateKeys();
        System.out.println("Keys generated.");
    }

    private void exportPublicKey() throws Exception {
        if (!keyManager.hasPublicKey()) {
            System.out.println("Public key is missing.");
            return;
        }
        Path path = FileDialogs.chooseSaveXmlFile(scanner, "Save public key", "PublicOnlyKey.xml");
        if (path == null) {
            System.out.println("Canceled.");
            return;
        }
        keyManager.exportPublicKey(path);
        System.out.println("Saved: " + path);
    }

    private void exportPrivateKey() throws Exception {
        if (!keyManager.hasPrivateKey()) {
            System.out.println("Private key is missing.");
            return;
        }
        Path path = FileDialogs.chooseSaveXmlFile(scanner, "Save private key", "PublicPrivateKey.xml");
        if (path == null) {
            System.out.println("Canceled.");
            return;
        }
        keyManager.exportPrivateKey(path);
        System.out.println("Saved: " + path);
    }

    private void importPublicKey() throws Exception {
        Path path = FileDialogs.chooseOpenXmlFile(scanner, "Select public key XML");
        if (path == null) {
            System.out.println("Canceled.");
            return;
        }
        keyManager.importPublicKey(path);
        System.out.println("Loaded: " + path);
    }

    private void importPrivateKey() throws Exception {
        Path path = FileDialogs.chooseOpenXmlFile(scanner, "Select private key XML");
        if (path == null) {
            System.out.println("Canceled.");
            return;
        }
        keyManager.importPrivateKey(path);
        System.out.println("Loaded: " + path);
    }

    private void encryptFile() throws Exception {
        if (!keyManager.hasPublicKey()) {
            System.out.println("Public key is missing.");
            return;
        }
        Path input = FileDialogs.chooseOpenAnyFile(scanner, "Select file to encrypt");
        if (input == null) {
            System.out.println("Canceled.");
            return;
        }
        Path output = FileDialogs.chooseSaveAnyFile(scanner, "Save encrypted file", "Encrypted.bin");
        if (output == null) {
            System.out.println("Canceled.");
            return;
        }
        fileCipher.encryptFile(input, output, keyManager.getPublicKey());
        System.out.println("Saved: " + output);
    }

    private void decryptFile() throws Exception {
        if (!keyManager.hasPrivateKey()) {
            System.out.println("Private key is missing.");
            return;
        }
        Path input = FileDialogs.chooseOpenAnyFile(scanner, "Select file to decrypt");
        if (input == null) {
            System.out.println("Canceled.");
            return;
        }
        Path output = FileDialogs.chooseSaveAnyFile(scanner, "Save decrypted file", "Decrypted.bin");
        if (output == null) {
            System.out.println("Canceled.");
            return;
        }
        fileCipher.decryptFile(input, output, keyManager.getPrivateKey());
        System.out.println("Saved: " + output);
    }

    private void showMessageExchange() throws Exception {
        messageExchangeDemo.show();
    }
}
