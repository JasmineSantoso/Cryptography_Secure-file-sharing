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
        if (outputSfsFile.getParent() != null) {
            Files.createDirectories(outputSfsFile.getParent());
        }

        // 1. Hitung SHA-256 & Digital Signature dari file asli
        byte[] fileHash = computeSha256(inputFile);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(senderPrivateKey);
        signer.update(fileHash);
        byte[] signatureBytes = signer.sign();

        // 2. Generate AES-256 Session Key & 96-bit Random IV
        KeyGenerator aesKeyGen = KeyGenerator.getInstance("AES");
        aesKeyGen.init(AES_KEY_SIZE, new SecureRandom());
        SecretKey aesKey = aesKeyGen.generateKey();

        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        // 3. Enkripsi AES Key menggunakan RSA-OAEP (Public Key Penerima)
        Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsaCipher.init(Cipher.ENCRYPT_MODE, recipientPublicKey, OAEP_SPEC);
        byte[] encryptedAesKey = rsaCipher.doFinal(aesKey.getEncoded());

        // 4. Susun Header & AAD (Authenticated Associated Data)
        byte[] fileNameBytes = inputFile.getFileName().toString().getBytes(StandardCharsets.UTF_8);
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

        // 5. Enkripsi File dengan AES-256-GCM + AAD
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
            byte[] finalBlock = aesCipher.doFinal(); // Sisa ciphertext + 16-byte GCM Auth Tag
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
        Files.createDirectories(outputDirectory);
        long totalFileSize = Files.size(inputSfsFile);

        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(inputSfsFile)))) {
            // 1. Baca & Validasi Header
            byte[] magic = new byte[4];
            in.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new SecurityException("Format file tidak valid (bukan file .sfs).");
            }

            int fileNameLen = in.readInt();
            if (fileNameLen <= 0 || fileNameLen > 1024) {
                throw new SecurityException("Panjang nama file pada header tidak valid.");
            }
            byte[] fileNameBytes = new byte[fileNameLen];
            in.readFully(fileNameBytes);
            String originalFileName = Path.of(new String(fileNameBytes, StandardCharsets.UTF_8))
                    .getFileName().toString(); // Mencegah path traversal

            int encKeyLen = in.readInt();
            if (encKeyLen <= 0 || encKeyLen > 1024) {
                throw new SecurityException("Panjang kunci terenkripsi tidak valid.");
            }
            byte[] encryptedAesKey = new byte[encKeyLen];
            in.readFully(encryptedAesKey);

            int ivLen = in.readInt();
            if (ivLen != GCM_IV_LENGTH) {
                throw new SecurityException("Panjang IV/nonce tidak valid.");
            }
            byte[] iv = new byte[ivLen];
            in.readFully(iv);

            int sigLen = in.readInt();
            if (sigLen <= 0 || sigLen > 1024) {
                throw new SecurityException("Panjang tanda tangan digital tidak valid.");
            }
            byte[] signatureBytes = new byte[sigLen];
            in.readFully(signatureBytes);

            byte[] expectedHash = new byte[32];
            in.readFully(expectedHash);

            // Rekonstruksi AAD untuk verifikasi integritas header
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

            // 2. Dekripsi AES Session Key dengan RSA-OAEP (Private Key Penerima)
            Cipher rsaCipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
            rsaCipher.init(Cipher.DECRYPT_MODE, recipientPrivateKey, OAEP_SPEC);
            byte[] aesKeyBytes = rsaCipher.doFinal(encryptedAesKey);
            SecretKey aesKey = new SecretKeySpec(aesKeyBytes, "AES");

            // 3. Dekripsi Ciphertext ke File Sementara (Temporary File)
            Cipher aesCipher = Cipher.getInstance("AES/GCM/NoPadding");
            aesCipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            aesCipher.updateAAD(headerBytes);

            Path tempFile = Files.createTempFile(outputDirectory, "sfs_tmp_", ".part");
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            long ciphertextSize = totalFileSize - headerBytes.length;
            long processed = 0;

            try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(tempFile))) {
                byte[] buffer = new byte[BUFFER_SIZE];
                int bytesRead;
                while ((bytesRead = in.read(buffer)) != -1) {
                    byte[] plainChunk = aesCipher.update(buffer, 0, bytesRead);
                    if (plainChunk != null) {
                        out.write(plainChunk);
                        sha256.update(plainChunk);
                    }
                    processed += bytesRead;
                    if (progressCallback != null && ciphertextSize > 0) {
                        progressCallback.accept((int) Math.min(100, (processed * 100) / ciphertextSize));
                    }
                }
                // Verifikasi GCM Authentication Tag (melempar AEADBadTagException jika dimodifikasi)
                byte[] finalPlain = aesCipher.doFinal();
                if (finalPlain != null) {
                    out.write(finalPlain);
                    sha256.update(finalPlain);
                }
            } catch (Exception ex) {
                Files.deleteIfExists(tempFile);
                throw ex;
            }

            // 4. Verifikasi SHA-256 & Digital Signature Pengirim
            byte[] actualHash = sha256.digest();
            if (!Arrays.equals(expectedHash, actualHash)) {
                Files.deleteIfExists(tempFile);
                throw new SecurityException("Verifikasi hash SHA-256 gagal!");
            }

            boolean sigValid = false;
            if (senderPublicKey != null) {
                Signature verifier = Signature.getInstance("SHA256withRSA");
                verifier.initVerify(senderPublicKey);
                verifier.update(actualHash);
                sigValid = verifier.verify(signatureBytes);
                if (!sigValid) {
                    Files.deleteIfExists(tempFile);
                    throw new SecurityException("Verifikasi tanda tangan digital pengirim GAGAL!");
                }
            }

            // 5. Pindahkan file sementara ke file output final
            Path finalOutput = outputDirectory.resolve(originalFileName);
            Files.move(tempFile, finalOutput, StandardCopyOption.REPLACE_EXISTING);

            return new DecryptResult(finalOutput, bytesToHex(actualHash), sigValid);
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
