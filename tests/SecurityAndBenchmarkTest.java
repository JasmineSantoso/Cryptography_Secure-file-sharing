import crypto.KeyManager;
import crypto.SecureFileService;

import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;


public class SecurityAndBenchmarkTest {

    public static void main(String[] args) throws Exception {
        Path tempDir = Files.createTempDirectory("sfs_test_");
        Path outDir = Files.createDirectories(tempDir.resolve("out"));
        Files.createDirectories(Path.of("results"));

        StringBuilder report = new StringBuilder();
        report.append("=== TEST ENVIRONMENT ===\n");
        report.append("OS      : ").append(System.getProperty("os.name")).append(" (").append(System.getProperty("os.arch")).append(")\n");
        report.append("Java    : ").append(System.getProperty("java.version")).append("\n");
        report.append("CPU Core: ").append(Runtime.getRuntime().availableProcessors()).append("\n\n");

        KeyPair alice = KeyManager.generateRSAKeyPair(); // pengirim
        KeyPair bob = KeyManager.generateRSAKeyPair();   // penerima 
        KeyPair eve = KeyManager.generateRSAKeyPair();   // penyerang / kunci salah

        report.append("=== 1. FUNCTIONAL & SECURITY NEGATIVE TESTS ===\n");

        // file uji 100 KB
        Path sampleFile = tempDir.resolve("secret_doc.bin");
        byte[] sampleData = new byte[100 * 1024];
        new SecureRandom().nextBytes(sampleData);
        Files.write(sampleFile, sampleData);

        Path encryptedFile = tempDir.resolve("secret_doc.sfs");
        SecureFileService.encryptFile(sampleFile, encryptedFile, bob.getPublic(), alice.getPrivate(), null);

        // Test 1: Normal Functionality
        SecureFileService.DecryptResult res = SecureFileService.decryptFile(
                encryptedFile, outDir, bob.getPrivate(), alice.getPublic(), null);
        boolean match = Arrays.equals(sampleData, Files.readAllBytes(res.outputFile));
        report.append("[PASS=").append(match && res.signatureValid)
              .append("] Normal Encrypt & Decrypt + Signature Valid\n");

        // Test 2: Wrong Recipient Private Key
        try {
            SecureFileService.decryptFile(encryptedFile, outDir, eve.getPrivate(), alice.getPublic(), null);
            report.append("[FAIL] Wrong Key harusnya ditolak!\n");
        } catch (BadPaddingException e) {
            report.append("[PASS] Wrong Private Key ditolak dengan aman (")
                  .append(e.getClass().getSimpleName()).append(")\n");
        }

        // Test 3: Ciphertext Tampering (ubah 1 bit terakhir)
        Path tamperedFile = tempDir.resolve("tampered.sfs");
        byte[] sfsBytes = Files.readAllBytes(encryptedFile);
        sfsBytes[sfsBytes.length - 1] ^= 0x01;
        Files.write(tamperedFile, sfsBytes);
        try {
            SecureFileService.decryptFile(tamperedFile, outDir, bob.getPrivate(), alice.getPublic(), null);
            report.append("[FAIL] Tampered file harusnya ditolak!\n");
        } catch (AEADBadTagException e) {
            report.append("[PASS] Ciphertext Tampering terdeteksi (")
                  .append(e.getClass().getSimpleName()).append(")\n");
        }

        // Test 4: Header/AAD Tampering (ubah 1 byte pada nama file di header)
        Path tamperedHeader = tempDir.resolve("tampered_header.sfs");
        byte[] headerModBytes = Files.readAllBytes(encryptedFile);
        headerModBytes[8] ^= 0x01; // byte pertama nama file setelah MAGIC (4) + int len (4)
        Files.write(tamperedHeader, headerModBytes);
        try {
            SecureFileService.decryptFile(tamperedHeader, outDir, bob.getPrivate(), alice.getPublic(), null);
            report.append("[FAIL] Header tampering harusnya ditolak!\n");
        } catch (AEADBadTagException e) {
            report.append("[PASS] Header/AAD Tampering terdeteksi (")
                  .append(e.getClass().getSimpleName()).append(")\n");
        }

        // Test 5: Wrong sender public key 
        try {
            SecureFileService.decryptFile(encryptedFile, outDir, bob.getPrivate(), eve.getPublic(), null);
            report.append("[FAIL] Wrong Sender Public Key harusnya ditolak!\n");
        } catch (SecurityException e) {
            report.append("[PASS] Invalid Sender Signature ditolak (")
                  .append(e.getMessage()).append(")\n");
        }

        // Test 6: Private key with password
        Path protectedKey = tempDir.resolve("alice_private.sfskey");
        char[] correctPassword = "password-kuat-untuk-tes".toCharArray();
        char[] wrongPassword = "password-salah-untuk-tes".toCharArray();

        try {
            KeyManager.savePrivateKey(alice.getPrivate(), protectedKey, correctPassword);

            java.security.PrivateKey loadedKey =
                    KeyManager.loadPrivateKey(protectedKey, correctPassword);

            boolean keyMatches = Arrays.equals(
                    alice.getPrivate().getEncoded(),
                    loadedKey.getEncoded()
            );

            report.append(keyMatches
                    ? "[PASS] Private key berhasil dibuka dengan password benar\n"
                    : "[FAIL] Private key yang dibuka tidak cocok\n");

            boolean wrongPasswordRejected = false;
            try {
                KeyManager.loadPrivateKey(protectedKey, wrongPassword);
            } catch (AEADBadTagException expected) {
                wrongPasswordRejected = true;
            }

            report.append(wrongPasswordRejected
                    ? "[PASS] Password private key yang salah ditolak\n"
                    : "[FAIL] Password private key yang salah tidak ditolak\n");
        } finally {
            Arrays.fill(correctPassword, '\0');
            Arrays.fill(wrongPassword, '\0');
        }

        // Test 7: Public key sender must available
        boolean missingSenderKeyRejected = false;

        try {
            SecureFileService.decryptFile(
                    encryptedFile,
                    outDir,
                    bob.getPrivate(),
                    null,
                    null
            );
        } catch (SecurityException expected) {
            missingSenderKeyRejected = true;
        }

        report.append(missingSenderKeyRejected
                ? "[PASS] Dekripsi tanpa public key pengirim ditolak\n"
                : "[FAIL] Dekripsi tanpa public key pengirim tidak ditolak\n");

        // Test 8: Performance benchmark
        report.append("\n=== 2. PERFORMANCE BENCHMARK (5 Repetitions) ===\n");
        int[] sizesMB = {1, 10, 50};
        int repetitions = 5;

        try (PrintWriter csv = new PrintWriter("results/benchmark_results.csv")) {
            csv.println("Size_MB,Avg_Encrypt_ms,Avg_Decrypt_ms,Encrypt_Throughput_MBps,Decrypt_Throughput_MBps");

            for (int sizeMB : sizesMB) {
                Path benchIn = tempDir.resolve("bench_" + sizeMB + "mb.bin");
                Path benchSfs = tempDir.resolve("bench_" + sizeMB + "mb.sfs");
                byte[] chunk = new byte[1024 * 1024];
                new SecureRandom().nextBytes(chunk);
                try (var os = Files.newOutputStream(benchIn)) {
                    for (int i = 0; i < sizeMB; i++) {
                        os.write(chunk);
                    }
                }

                long totalEncNs = 0;
                long totalDecNs = 0;

                for (int r = 0; r < repetitions; r++) {
                    long t1 = System.nanoTime();
                    SecureFileService.encryptFile(benchIn, benchSfs, bob.getPublic(), alice.getPrivate(), null);
                    long t2 = System.nanoTime();
                    SecureFileService.decryptFile(benchSfs, outDir, bob.getPrivate(), alice.getPublic(), null);
                    long t3 = System.nanoTime();

                    totalEncNs += (t2 - t1);
                    totalDecNs += (t3 - t2);
                }

                double avgEncMs = (totalEncNs / (double) repetitions) / 1_000_000.0;
                double avgDecMs = (totalDecNs / (double) repetitions) / 1_000_000.0;
                double encMbps = sizeMB / (avgEncMs / 1000.0);
                double decMbps = sizeMB / (avgDecMs / 1000.0);

                String line = String.format(
                        "Size: %2d MB | Enc: %7.2f ms (%.2f MB/s) | Dec: %7.2f ms (%.2f MB/s)",
                        sizeMB, avgEncMs, encMbps, avgDecMs, decMbps
                );
                report.append(line).append("\n");
                csv.printf("%d,%.2f,%.2f,%.2f,%.2f%n", sizeMB, avgEncMs, avgDecMs, encMbps, decMbps);
            }
        }

        String finalReport = report.toString();
        System.out.println(finalReport);
        Files.writeString(Path.of("results/security_test_report.txt"), finalReport);
        System.out.println("Laporan tes disimpan ke: results/security_test_report.txt");
        System.out.println("Hasil benchmark disimpan ke: results/benchmark_results.csv");
    }


}
