package crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

public class KeyManager {

    public static final int RSA_KEY_SIZE = 2048;
    public static final int PBKDF2_ITERATIONS = 600_000;
    private static final int MIN_PBKDF2_ITERATIONS = 100_000;
    private static final int MAX_PBKDF2_ITERATIONS = 2_000_000;
    private static final int SALT_LENGTH = 16;
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH_BITS = 128;
    private static final int AES_KEY_LENGTH_BITS = 256;
    private static final int MAX_PRIVATE_KEY_FILE_SIZE = 1024 * 1024;
    private static final byte[] ENCRYPTED_KEY_MAGIC = {'S', 'F', 'S', 'K'};
    private static final int ENCRYPTED_KEY_VERSION = 1;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static KeyPair generateRSAKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(RSA_KEY_SIZE, SECURE_RANDOM);
        return keyGen.generateKeyPair();
    }

    public static void savePublicKey(PublicKey publicKey, Path path) throws IOException {
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }
        String encoded = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                .encodeToString(publicKey.getEncoded());
        String pem = "-----BEGIN PUBLIC KEY-----\n" + encoded + "\n-----END PUBLIC KEY-----\n";
        Files.writeString(path, pem, StandardCharsets.UTF_8);
    }

    // menyimpan kunci privat PKCS#8 di dalam amplop AES-GCM yang memiliki versi dan dienkripsi dengan kata sandi
    public static void savePrivateKey(PrivateKey privateKey, Path path, char[] password) throws Exception {
        requirePassword(password);
        if (path.getParent() != null) {
            Files.createDirectories(path.getParent());
        }

        byte[] salt = new byte[SALT_LENGTH];
        byte[] iv = new byte[GCM_IV_LENGTH];
        SECURE_RANDOM.nextBytes(salt);
        SECURE_RANDOM.nextBytes(iv);

        byte[] encodedPrivateKey = privateKey.getEncoded();
        byte[] header = makeKeyHeader(PBKDF2_ITERATIONS, salt, iv, encodedPrivateKey.length + 16);
        try {
            byte[] derivedKey = deriveKey(password, salt, PBKDF2_ITERATIONS);
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(derivedKey, "AES"),
                        new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
                cipher.updateAAD(header);
                byte[] encrypted = cipher.doFinal(encodedPrivateKey);

                ByteArrayOutputStream fileBytes = new ByteArrayOutputStream(header.length + encrypted.length);
                fileBytes.write(header);
                fileBytes.write(encrypted);
                Files.write(path, fileBytes.toByteArray());
                Arrays.fill(encrypted, (byte) 0);
            } finally {
                Arrays.fill(derivedKey, (byte) 0);
            }
        } finally {
            Arrays.fill(encodedPrivateKey, (byte) 0);
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(iv, (byte) 0);
        }
    }

    public static PublicKey loadPublicKey(Path path) throws Exception {
        String pem = Files.readString(path, StandardCharsets.UTF_8)
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(pem);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);
        return KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    public static boolean isEncryptedPrivateKey(Path path) throws IOException {
        if (Files.size(path) < ENCRYPTED_KEY_MAGIC.length) {
            return false;
        }
        byte[] prefix = new byte[ENCRYPTED_KEY_MAGIC.length];
        try (DataInputStream in = new DataInputStream(Files.newInputStream(path))) {
            in.readFully(prefix);
            return Arrays.equals(prefix, ENCRYPTED_KEY_MAGIC);
        } catch (IOException ex) {
            return false;
        }
    }

    // memuat kunci SFSK terenkripsi yang baru, atau kunci PKCS#8 PEM lama yang tidak dienkripsi
    public static PrivateKey loadPrivateKey(Path path, char[] password) throws Exception {
        long fileSize = Files.size(path);
        if (fileSize <= 0 || fileSize > MAX_PRIVATE_KEY_FILE_SIZE) {
            throw new SecurityException("Ukuran file private key tidak valid.");
        }
        byte[] fileBytes = Files.readAllBytes(path);
        if (startsWith(fileBytes, ENCRYPTED_KEY_MAGIC)) {
            requirePassword(password);
            return loadEncryptedPrivateKey(fileBytes, password);
        }

        String pem = new String(fileBytes, StandardCharsets.UTF_8)
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(pem);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }

    private static PrivateKey loadEncryptedPrivateKey(byte[] fileBytes, char[] password) throws Exception {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(fileBytes))) {
            byte[] magic = new byte[ENCRYPTED_KEY_MAGIC.length];
            in.readFully(magic);
            int version = in.readUnsignedByte();
            int iterations = in.readInt();
            int saltLength = in.readUnsignedByte();
            int ivLength = in.readUnsignedByte();
            int ciphertextLength = in.readInt();

            if (version != ENCRYPTED_KEY_VERSION
                    || iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS
                    || saltLength != SALT_LENGTH || ivLength != GCM_IV_LENGTH
                    || ciphertextLength < 16 || ciphertextLength != in.available() - saltLength - ivLength) {
                throw new SecurityException("Format atau parameter private key terenkripsi tidak valid.");
            }

            byte[] salt = new byte[saltLength];
            byte[] iv = new byte[ivLength];
            byte[] ciphertext = new byte[ciphertextLength];
            in.readFully(salt);
            in.readFully(iv);
        
            byte[] header = makeKeyHeader(iterations, salt, iv, ciphertextLength);
            in.readFully(ciphertext);

            byte[] derivedKey = deriveKey(password, salt, iterations);
            try {
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(derivedKey, "AES"),
                        new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
                cipher.updateAAD(header);
                byte[] encodedKey = cipher.doFinal(ciphertext);
                try {
                    return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(encodedKey));
                } finally {
                    Arrays.fill(encodedKey, (byte) 0);
                }
            } finally {
                Arrays.fill(derivedKey, (byte) 0);
                Arrays.fill(salt, (byte) 0);
                Arrays.fill(iv, (byte) 0);
                Arrays.fill(ciphertext, (byte) 0);
            }
        } catch (IOException ex) {
            throw new SecurityException("File private key terpotong atau rusak.", ex);
        }
    }

    private static byte[] makeKeyHeader(int iterations, byte[] salt, byte[] iv, int ciphertextLength) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.write(ENCRYPTED_KEY_MAGIC);
            out.writeByte(ENCRYPTED_KEY_VERSION);
            out.writeInt(iterations);
            out.writeByte(salt.length);
            out.writeByte(iv.length);
            out.writeInt(ciphertextLength);
            out.write(salt);
            out.write(iv);
        }
        return bytes.toByteArray();
    }

    private static byte[] deriveKey(char[] password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, AES_KEY_LENGTH_BITS);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static boolean startsWith(byte[] input, byte[] prefix) {
        if (input.length < prefix.length) return false;
        for (int i = 0; i < prefix.length; i++) {
            if (input[i] != prefix[i]) return false;
        }
        return true;
    }

    private static void requirePassword(char[] password) {
        if (password == null || password.length < 12) {
            throw new IllegalArgumentException("Password private key harus minimal 12 karakter.");
        }
    }
}