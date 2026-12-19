package crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.function.IntConsumer;

public class SecureFileService {

    private static final byte[] MAGIC = "SFS1".getBytes(StandardCharsets.UTF_8);
    private static final int AES_KEY_SIZE = 256;
    private static final int GCM_IV_LENGTH = 12;   // 96-bit nonce
    private static final int GCM_TAG_LENGTH = 128; // 128-bit authentication tag
    private static final int GCM_TAG_LENGTH_BYTES = GCM_TAG_LENGTH / 8;
    private static final int MAX_FILE_NAME_LENGTH = 1024;
    private static final int BUFFER_SIZE = 64 * 1024; // 64 KB buffer

    private static final OAEPParameterSpec OAEP_SPEC = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT
    );

    public static class DecryptResult {
        public final Path outputFile;
        public final String sha256Hex;
        public final boolean signatureValid;

        public DecryptResult(Path outputFile, String sha256Hex, boolean signatureValid) {
            this.outputFile = outputFile;
            this.sha256Hex = sha256Hex;
            this.signatureValid = signatureValid;
        }
    }

    public static String encryptFile(
            Path inputFile,
            Path outputSfsFile,
            PublicKey recipientPublicKey,
            PrivateKey senderPrivateKey,
            IntConsumer progressCallback
    ) throws Exception {
        if (inputFile == null || outputSfsFile == null || recipientPublicKey == null || senderPrivateKey == null) {
            throw new IllegalArgumentException("Input, output, dan kedua kunci wajib tersedia.");
        }
        Path normalizedInput = inputFile.toAbsolutePath().normalize();
        Path normalizedOutput = outputSfsFile.toAbsolutePath().normalize();
        if (normalizedInput.equals(normalizedOutput)
                || (Files.exists(outputSfsFile) && Files.isSameFile(inputFile, outputSfsFile))) {
            throw new SecurityException("File output enkripsi tidak boleh sama dengan file sumber.");
        }
        byte[] fileNameBytes = encodeAndValidateFileName(inputFile.getFileName().toString());
        if (outputSfsFile.getParent() != null) {
            Files.createDirectories(outputSfsFile.getParent());
        }

        // hitung SHA-256 dan digital signature dari file asli
        byte[] fileHash = computeSha256(inputFile);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(senderPrivateKey);
        signer.update(fileHash);
        byte[] signatureBytes = signer.sign();

        // generate AES-256 session key dan 96-bit Random IV
        KeyGenerator aesKeyGen = KeyGenerator.getInstance("AES");
        aesKeyGen.init(AES_KEY_SIZE, new SecureRandom());
        SecretKey aesKey = aesKeyGen.generateKey();

        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        // enkripsi AES Key menggunakan RSA-OAEP (public key penerima)
        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsaCipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey, OAEP_SPEC);
        byte[] encryptedAesKey = rsaCipher.doFinal(aesKey.getEncoded());

        // susun Header & AAD (Authenticated Associated Data)
        ByteArrayOutputStream headerStream = new ByteArrayOutputStream();
        DataOutputStream headerOut = new DataOutputStream(headerStream);
        headerOut.write(MAGIC);
        headerOut.writeInt(fileNameBytes.length);
        headerOut.write(fileNameBytes);
        headerOut.writeInt(encryptedAesKey.length);
        headerOut.write(encryptedAesKey);
        headerOut.writeInt(iv.length);
        headerOut.write(iv);
        headerOut.writeInt(signatureBytes.length);
        headerOut.write(signatureBytes);
        headerOut.write(fileHash); // 32 bytes
        byte[] headerBytes = headerStream.toByteArray();

        // enkripsi File dengan AES-256-GCM + AAD
        Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
        aesCipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        aesCipher.updateAAD(headerBytes);

        long totalBytes = Files.size(inputFile);
        long processed = 0;

        try (InputStream in = new BufferedInputStream(Files.newInputStream(inputFile));
             OutputStream out = new BufferedOutputStream(Files.newOutputStream(outputSfsFile))) {
            out.write(headerBytes);
            byte[] buffer = new byte[BUFFER_SIZE];
            int bytesRead;
            while ((bytesRead = in.read(buffer)) != -1) {
                byte[] encryptedChunk = aesCipher.update(buffer, 0, bytesRead);
                if (encryptedChunk != null) {
                    out.write(encryptedChunk);
                }
                processed += bytesRead;
                if (progressCallback != null && totalBytes > 0) {
                    progressCallback.accept((int) ((processed * 100) / totalBytes));
                }
            }
            byte[] finalBlock = aesCipher.doFinal(); // sisa ciphertext + 16-byte GCM Auth Tag
            if (finalBlock != null) {
                out.write(finalBlock);
            }
        }

        return bytesToHex(fileHash);
    }

    public static DecryptResult decryptFile(
            Path inputSfsFile,
            Path outputDirectory,
            PrivateKey recipientPrivateKey,
            PublicKey senderPublicKey,
            IntConsumer progressCallback
    ) throws Exception {
        if (inputSfsFile == null || outputDirectory == null || recipientPrivateKey == null) {
            throw new IllegalArgumentException("Paket, folder output, dan private key penerima wajib tersedia.");
        }
        if (senderPublicKey == null) {
            throw new SecurityException("Public key pengirim wajib tersedia untuk verifikasi tanda tangan.");
        }
        Files.createDirectories(outputDirectory);
        long totalFileSize = Files.size(inputSfsFile);
        long minimumPackageSize = 4L + 4 + 1 + 4 + 1 + 4 + GCM_IV_LENGTH + 4 + 1 + 32 + GCM_TAG_LENGTH_BYTES;
        if (totalFileSize < minimumPackageSize) {
            throw new SecurityException("Paket .sfs terlalu kecil atau terpotong.");
        }

        Path outputRoot = outputDirectory.toAbsolutePath().normalize().toRealPath();

        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(inputSfsFile)))) {
            // baca dan validasi header
            byte[] magic = new byte[4];
            in.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new SecurityException("Format file tidak valid (bukan file .sfs).");
            }

            int fileNameLen = in.readInt();
            if (fileNameLen <= 0 || fileNameLen > MAX_FILE_NAME_LENGTH || fileNameLen > totalFileSize) {
                throw new SecurityException("Panjang nama file pada header tidak valid.");
            }
            byte[] fileNameBytes = new byte[fileNameLen];
            in.readFully(fileNameBytes);
            String originalFileName = decodeAndValidateFileName(fileNameBytes);

            int encKeyLen = in.readInt();
            if (encKeyLen <= 0 || encKeyLen > 1024 || encKeyLen > in.available()) {
                throw new SecurityException("Panjang kunci terenkripsi tidak valid.");
            }
            byte[] encryptedAesKey = new byte[encKeyLen];
            in.readFully(encryptedAesKey);

            int ivLen = in.readInt();
            if (ivLen != GCM_IV_LENGTH || ivLen > in.available()) {
                throw new SecurityException("Panjang IV/nonce tidak valid.");
            }
            byte[] iv = new byte[ivLen];
            in.readFully(iv);

            int sigLen = in.readInt();
            if (sigLen <= 0 || sigLen > 1024 || sigLen > in.available()) {
                throw new SecurityException("Panjang tanda tangan digital tidak valid.");
            }
            byte[] signatureBytes = new byte[sigLen];
            in.readFully(signatureBytes);

            byte[] expectedHash = new byte[32];
            in.readFully(expectedHash);

            // rekonstruksi AAD untuk verifikasi integritas header
            ByteArrayOutputStream headerStream = new ByteArrayOutputStream();
            DataOutputStream headerOut = new DataOutputStream(headerStream);
            headerOut.write(magic);
            headerOut.writeInt(fileNameLen);
            headerOut.write(fileNameBytes);
            headerOut.writeInt(encKeyLen);
            headerOut.write(encryptedAesKey);
            headerOut.writeInt(ivLen);
            headerOut.write(iv);
            headerOut.writeInt(sigLen);
            headerOut.write(signatureBytes);
            headerOut.write(expectedHash);
            byte[] headerBytes = headerStream.toByteArray();
            long ciphertextSize = totalFileSize - headerBytes.length;
            if (ciphertextSize < GCM_TAG_LENGTH_BYTES || ciphertextSize != in.available()) {
                throw new SecurityException("Panjang ciphertext pada paket .sfs tidak valid atau paket terpotong.");
            }

            // dekripsi AES Session Key dengan RSA-OAEP (Private Key Penerima)
            Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
            rsaCipher.init(Cipher.DECRYPT_MODE, recipientPrivateKey, OAEP_SPEC);
            byte[] aesKeyBytes = rsaCipher.doFinal(encryptedAesKey);
            if (aesKeyBytes.length != AES_KEY_SIZE / 8) {
                Arrays.fill(aesKeyBytes, (byte) 0);
                throw new SecurityException("Panjang kunci AES hasil RSA tidak valid.");
            }
            SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");
            Arrays.fill(aesKeyBytes, (byte) 0);

            // dekripsi ciphertext ke file sementara 
            Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
            aesCipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            aesCipher.updateAAD(headerBytes);

            Path tempFile = Files.createTempFile(outputRoot, "sfs_tmp_", ".part");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            long processed = 0;

            boolean moved = false;
            try {
                try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(tempFile))) {
                    byte[] buffer = new byte[BUFFER_SIZE];
                    int bytesRead;
                    while ((bytesRead = in.read(buffer)) != -1) {
                        byte[] plainChunk = aesCipher.update(buffer, 0, bytesRead);
                        if (plainChunk != null) {
                            out.write(plainChunk);
                            sha256.update(plainChunk);
                            Arrays.fill(plainChunk, (byte) 0);
                        }
                        processed += bytesRead;
                        if (progressCallback != null && ciphertextSize > 0) {
                            progressCallback.accept((int) Math.min(100, (processed * 100) / ciphertextSize));
                        }
                    }
                    byte[] finalPlain = aesCipher.doFinal();
                    if (finalPlain != null) {
                        out.write(finalPlain);
                        sha256.update(finalPlain);
                        Arrays.fill(finalPlain, (byte) 0);
                    }
                }

                byte[] actualHash = sha256.digest();
                if (!MessageDigest.isEqual(expectedHash, actualHash)) {
                    throw new SecurityException("Verifikasi hash SHA-256 gagal!");
                }

                Signature verifier = Signature.getInstance("SHA256withRSA");
                verifier.initVerify(senderPublicKey);
                verifier.update(actualHash);
                boolean sigValid = verifier.verify(signatureBytes);
                if (!sigValid) {
                    throw new SecurityException("Verifikasi tanda tangan digital pengirim GAGAL!");
                }

            Path finalOutput = outputDirectory.resolve(originalFileName);
            Path normalizedFinalOutput = finalOutput.toAbsolutePath().normalize();
            if (!normalizedFinalOutput.startsWith(outputRoot)) {
                throw new SecurityException("Path hasil dekripsi berada di luar folder output.");
            }
            Files.move(tempFile, normalizedFinalOutput, StandardCopyOption.REPLACE_EXISTING);
            moved = true;

            return new DecryptResult(normalizedFinalOutput, bytesToHex(actualHash), true);
            } finally {
                if (!moved) Files.deleteIfExists(tempFile);
            }
        }
    }

    private static String decodeAndValidateFileName(byte[] bytes) {
        try {
            String name = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
            validateFileName(name);
            return name;
        } catch (CharacterCodingException ex) {
            throw new SecurityException("Nama file pada header bukan UTF-8 yang valid.", ex);
        }
    }

    private static byte[] encodeAndValidateFileName(String name) {
        validateFileName(name);
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(name));
            if (encoded.remaining() > MAX_FILE_NAME_LENGTH) {
                throw new SecurityException("Nama file terlalu panjang setelah encoding UTF-8.");
            }
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException ex) {
            throw new SecurityException("Nama file tidak dapat dienkode sebagai UTF-8.", ex);
        }
    }

    private static void validateFileName(String name) {
        if (name == null || name.isEmpty() || name.equals(".") || name.equals("..")
                || name.length() > MAX_FILE_NAME_LENGTH
                || name.endsWith(".") || name.endsWith(" ")) {
            throw new SecurityException("Nama file tidak valid.");
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '/' || c == '\\' || c == ':' || c == '<' || c == '>' || c == '"'
                    || c == '|' || c == '?' || c == '*' || Character.isISOControl(c)) {
                throw new SecurityException("Nama file mengandung karakter yang tidak diizinkan.");
            }
        }
        String deviceName = name;
        int dot = deviceName.indexOf('.');
        if (dot >= 0) deviceName = deviceName.substring(0, dot);
        String upperDeviceName = deviceName.toUpperCase(java.util.Locale.ROOT);
        if (upperDeviceName.equals("CON") || upperDeviceName.equals("PRN") || upperDeviceName.equals("AUX")
                || upperDeviceName.equals("NUL") || upperDeviceName.matches("COM[1-9]")
                || upperDeviceName.matches("LPT[1-9]")) {
            throw new SecurityException("Nama file menggunakan nama perangkat yang dicadangkan.");
        }
    }

    public static byte[] computeSha256(Path file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new BufferedInputStream(Files.newInputStream(file))) {
            byte[] buffer = new byte[BUFFER_SIZE];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
        }
        return digest.digest();
    }

    public static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}