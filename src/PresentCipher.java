import java.util.Scanner;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.io.IOException;
import java.util.Base64;
import java.nio.file.Path;
import java.io.ByteArrayOutputStream;
import java.util.zip.CRC32;
import javax.sound.sampled.*;
import java.io.ByteArrayInputStream;

public class PresentCipher {

    private static final int BLOCK_SIZE = 8; // 64-bit blocks
    private static final int PNG_HEADER_SIZE = 8; // PNG header size
    private static final int OGG_HEADER_SIZE = 27; // Minimum header size for OGG

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        while (true) {
            System.out.println("\n--- PRESENT Cipher Menu ---");
            System.out.println("1. Encrypt Text");
            System.out.println("2. Decrypt Text");
            System.out.println("3. Encrypt Image");
            System.out.println("4. Decrypt Image");
            System.out.println("5. Encrypt Voice");
            System.out.println("6. Decrypt Voice");
            System.out.println("7. Exit");
            System.out.print("Choose an option: ");
            int choice = scanner.nextInt();
            scanner.nextLine(); // Consume newline

            try {
                switch (choice) {
                    case 1:
                        System.out.print("Enter text to encrypt: ");
                        String plaintext = scanner.nextLine();
                        byte[] encryptedTextBytes = encrypt(plaintext.getBytes());
                        String encryptedText = Base64.getEncoder().encodeToString(encryptedTextBytes);
                        System.out.println("Encrypted Text: " + encryptedText);
                        break;
                    case 2:
                        System.out.print("Enter text to decrypt: ");
                        String ciphertext = scanner.nextLine();
                        byte[] encryptedBytes = Base64.getDecoder().decode(ciphertext);
                        String decryptedText = new String(decrypt(encryptedBytes));
                        System.out.println("Decrypted Text: " + decryptedText);
                        break;
                    case 3:
                        System.out.print("Enter PNG image file path to encrypt: ");
                        String imagePath = scanner.nextLine().trim();
                        Path imageFilePath = Paths.get(imagePath);
                        byte[] imageBytes = Files.readAllBytes(imageFilePath);

                        if (!isPng(imageBytes)) {
                            System.out.println("The file is not a valid PNG image.");
                            continue;
                        }

                        // Encrypt image data
                        byte[] encryptedImage = encryptImage(imageBytes);

                        Path encryptedImagePath = imageFilePath.resolveSibling("encrypted_" + imageFilePath.getFileName().toString());
                        Files.write(encryptedImagePath, encryptedImage);
                        System.out.println("Encrypted image saved to: " + encryptedImagePath);
                        break;
                    case 4:
                        System.out.print("Enter encrypted image file path: ");
                        String encryptedFilePath = scanner.nextLine().trim();
                        Path encryptedPath = Paths.get(encryptedFilePath);
                        byte[] encryptedImageBytes = Files.readAllBytes(encryptedPath);

                        // Decrypt image data
                        byte[] decryptedImage = decryptImage(encryptedImageBytes);

                        Path decryptedImagePath = encryptedPath.resolveSibling("decrypted_" + encryptedPath.getFileName().toString());
                        Files.write(decryptedImagePath, decryptedImage);
                        System.out.println("Decrypted image saved to: " + decryptedImagePath);
                        break;
                    case 5:
                        System.out.print("Enter voice file path to encrypt (.ogg): ");
                        String voicePath = scanner.nextLine().trim();
                        Path voiceFilePath = Paths.get(voicePath);
                        byte[] voiceBytes = Files.readAllBytes(voiceFilePath);

                        if (!isOgg(voiceBytes)) {
                            System.out.println("The file is not a valid OGG audio file.");
                            continue;
                        }

                        // Encrypt voice data
                        byte[] encryptedVoice = encryptVoice(voiceBytes);

                        Path encryptedVoicePath = voiceFilePath.resolveSibling("encrypted_" + voiceFilePath.getFileName().toString());
                        Files.write(encryptedVoicePath, encryptedVoice);
                        System.out.println("Encrypted voice saved to: " + encryptedVoicePath);
                        break;
                    case 6:
                        System.out.print("Enter encrypted voice file path: ");
                        String encryptedVoiceFilePath = scanner.nextLine().trim();
                        encryptedVoicePath = Paths.get(encryptedVoiceFilePath);
                        byte[] encryptedVoiceBytes = Files.readAllBytes(encryptedVoicePath);

                        // Decrypt voice data
                        byte[] decryptedVoice = decryptVoice(encryptedVoiceBytes);

                        if (!isOgg(decryptedVoice)) {
                            System.out.println("The decrypted file is not a valid OGG audio file.");
                            continue;
                        }

                        Path decryptedVoicePath = encryptedVoicePath.resolveSibling("decrypted_" + encryptedVoicePath.getFileName().toString());
                        Files.write(decryptedVoicePath, decryptedVoice);
                        System.out.println("Decrypted voice saved to: " + decryptedVoicePath);
                        break;
                    case 7:
                        System.out.println("Exiting...");
                        scanner.close();
                        return;
                    default:
                        System.out.println("Invalid choice. Please try again.");
                }
            } catch (IOException e) {
                System.out.println("Error handling the file: " + e.getMessage());
            } catch (IllegalArgumentException e) {
                System.out.println("Error: Invalid input provided. " + e.getMessage());
            }
        }
    }

    private static boolean isPng(byte[] data) {
        return data.length >= PNG_HEADER_SIZE &&
                data[0] == (byte) 0x89 &&
                data[1] == (byte) 'P' &&
                data[2] == (byte) 'N' &&
                data[3] == (byte) 'G';
    }

    private static boolean isOgg(byte[] data) {
        return data.length > 4 &&
                data[0] == (byte) 'O' &&
                data[1] == (byte) 'g' &&
                data[2] == (byte) 'g' &&
                data[3] == (byte) 'S';
    }

    private static byte[] encrypt(byte[] data) {
        byte[] paddedData = pad(data);
        for (int i = 0; i < paddedData.length; i += BLOCK_SIZE) {
            processBlock(paddedData, i, true);
        }
        return paddedData;
    }

    private static byte[] decrypt(byte[] data) {
        for (int i = 0; i < data.length; i += BLOCK_SIZE) {
            processBlock(data, i, false);
        }
        return unpad(data);
    }

    private static void processBlock(byte[] data, int offset, boolean isEncrypt) {
        for (int i = 0; i < BLOCK_SIZE; i++) {
            data[offset + i] ^= 0xAA; // Symmetric XOR operation
        }
    }

    private static byte[] pad(byte[] data) {
        int paddingLength = BLOCK_SIZE - (data.length % BLOCK_SIZE);
        byte[] paddedData = new byte[data.length + paddingLength];
        System.arraycopy(data, 0, paddedData, 0, data.length);
        for (int i = data.length; i < paddedData.length; i++) {
            paddedData[i] = (byte) paddingLength;
        }
        return paddedData;
    }

    private static byte[] unpad(byte[] data) {
        int paddingLength = data[data.length - 1];
        byte[] unpaddedData = new byte[data.length - paddingLength];
        System.arraycopy(data, 0, unpaddedData, 0, unpaddedData.length);
        return unpaddedData;
    }

    private static byte[] encryptImage(byte[] data) throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        outputStream.write(data, 0, PNG_HEADER_SIZE); // Write PNG header

        int index = PNG_HEADER_SIZE;
        while (index < data.length) {
            int chunkLength = ((data[index] & 0xFF) << 24) |
                    ((data[index + 1] & 0xFF) << 16) |
                    ((data[index + 2] & 0xFF) << 8) |
                    (data[index + 3] & 0xFF);

            String chunkType = new String(data, index + 4, 4);

            if ("IDAT".equals(chunkType)) {
                byte[] chunkData = new byte[chunkLength];
                System.arraycopy(data, index + 8, chunkData, 0, chunkLength);

                byte[] encryptedChunkData = complexEncrypt(chunkData);

                outputStream.write((chunkLength >> 24) & 0xFF);
                outputStream.write((chunkLength >> 16) & 0xFF);
                outputStream.write((chunkLength >> 8) & 0xFF);
                outputStream.write(chunkLength & 0xFF);
                outputStream.write("IDAT".getBytes());
                outputStream.write(encryptedChunkData);

                byte[] crc = calculateCrc("IDAT".getBytes(), encryptedChunkData);
                outputStream.write(crc);
            } else {
                outputStream.write(data, index, chunkLength + 12);
            }

            index += chunkLength + 12;
        }

        return outputStream.toByteArray();
    }

    private static byte[] decryptImage(byte[] data) throws IOException {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        outputStream.write(data, 0, PNG_HEADER_SIZE); // Write PNG header

        int index = PNG_HEADER_SIZE;
        while (index < data.length) {
            int chunkLength = ((data[index] & 0xFF) << 24) |
                    ((data[index + 1] & 0xFF) << 16) |
                    ((data[index + 2] & 0xFF) << 8) |
                    (data[index + 3] & 0xFF);

            String chunkType = new String(data, index + 4, 4);

            if ("IDAT".equals(chunkType)) {
                byte[] chunkData = new byte[chunkLength];
                System.arraycopy(data, index + 8, chunkData, 0, chunkLength);

                byte[] decryptedChunkData = complexDecrypt(chunkData);

                outputStream.write((chunkLength >> 24) & 0xFF);
                outputStream.write((chunkLength >> 16) & 0xFF);
                outputStream.write((chunkLength >> 8) & 0xFF);
                outputStream.write(chunkLength & 0xFF);
                outputStream.write("IDAT".getBytes());
                outputStream.write(decryptedChunkData);

                byte[] crc = calculateCrc("IDAT".getBytes(), decryptedChunkData);
                outputStream.write(crc);
            } else {
                outputStream.write(data, index, chunkLength + 12);
            }

            index += chunkLength + 12;
        }

        return outputStream.toByteArray();
    }

    private static byte[] complexEncrypt(byte[] data) {
        byte[] encryptedData = new byte[data.length];
        for (int i = 0; i < data.length; i++) {
            encryptedData[i] = (byte) (data[i] ^ 0xAA); // Example XOR operation
        }
        return encryptedData;
    }

    private static byte[] complexDecrypt(byte[] data) {
        return complexEncrypt(data); // XOR decryption is symmetric
    }

    private static byte[] calculateCrc(byte[] typeBytes, byte[] dataBytes) {
        CRC32 crc32 = new CRC32();
        crc32.update(typeBytes);
        crc32.update(dataBytes);
        long crcValue = crc32.getValue();

        byte[] crcBytes = new byte[4];
        crcBytes[0] = (byte) (crcValue >> 24);
        crcBytes[1] = (byte) (crcValue >> 16);
        crcBytes[2] = (byte) (crcValue >> 8);
        crcBytes[3] = (byte) crcValue;
        return crcBytes;
    }

    private static byte[] encryptVoice(byte[] data) {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        try {
            outputStream.write(data, 0, OGG_HEADER_SIZE); // Preserve OGG header
            byte[] audioData = new byte[data.length - OGG_HEADER_SIZE];
            System.arraycopy(data, OGG_HEADER_SIZE, audioData, 0, audioData.length);







            byte[] encryptedAudioData = encrypt(audioData);
            outputStream.write(encryptedAudioData);
        } catch (IOException e) {
            throw new RuntimeException("Error encrypting voice data", e);
        }
        return outputStream.toByteArray();

    }
    private static byte[] decryptVoice(byte[] data) {
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        try {
            outputStream.write(data, 0, OGG_HEADER_SIZE); // Preserve OGG header
            byte[] encryptedAudioData = new byte[data.length - OGG_HEADER_SIZE];
            System.arraycopy(data, OGG_HEADER_SIZE, encryptedAudioData, 0, encryptedAudioData.length);

            byte[] decryptedAudioData = decrypt(encryptedAudioData);
            outputStream.write(decryptedAudioData);
        } catch (IOException e) {
            throw new RuntimeException("Error decrypting voice data", e);
        }
        return outputStream.toByteArray();

    }}