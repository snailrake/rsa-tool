package com.example.rsatool;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Scanner;

public final class FileDialogs {
    private FileDialogs() {
    }

    public static Path chooseOpenXmlFile(Scanner scanner, String title) {
        return choosePath(scanner, true, title, null);
    }

    public static Path chooseSaveXmlFile(Scanner scanner, String title, String fileName) {
        return choosePath(scanner, false, title, fileName);
    }

    public static Path chooseOpenAnyFile(Scanner scanner, String title) {
        return choosePath(scanner, true, title, null);
    }

    public static Path chooseSaveAnyFile(Scanner scanner, String title, String fileName) {
        return choosePath(scanner, false, title, fileName);
    }

    private static Path choosePath(Scanner scanner, boolean open, String title, String fileName) {
        System.out.println(title + ".");
        if (fileName != null) {
            System.out.println("Default file name: " + fileName);
        }
        System.out.print(open ? "Open path: " : "Save path: ");

        if (!scanner.hasNextLine()) {
            return null;
        }
        String input = scanner.nextLine().trim();
        if (input.isEmpty()) {
            return null;
        }

        Path path = Path.of(input);
        if (!open && fileName != null && Files.isDirectory(path)) {
            path = path.resolve(fileName);
        }
        if (open && Files.notExists(path)) {
            throw new IllegalArgumentException("File not found: " + path);
        }
        return path;
    }
}
