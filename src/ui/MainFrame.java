package ui;

import crypto.KeyManager;
import crypto.SecureFileService;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.io.File;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

public class MainFrame extends JFrame {

    private final JTextArea logArea = new JTextArea(6, 50);
    private final JProgressBar progressBar = new JProgressBar(0, 100);

    public MainFrame() {
        setTitle("Secure File Sharing System (AES-256-GCM + RSA-2048 OAEP + SHA-256)");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(740, 560);
        setLocationRelativeTo(null);

        JTabbedPane tabbedPane = new JTabbedPane();
        tabbedPane.addTab("1. Key Management", createKeyPanel());
        tabbedPane.addTab("2. Encrypt & Share", createEncryptPanel());
        tabbedPane.addTab("3. Decrypt & Verify", createDecryptPanel());

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        progressBar.setStringPainted(true);

        JPanel bottomPanel = new JPanel(new BorderLayout(5, 5));
        bottomPanel.setBorder(new EmptyBorder(5, 10, 10, 10));
        bottomPanel.add(progressBar, BorderLayout.NORTH);
        bottomPanel.add(new JScrollPane(logArea), BorderLayout.CENTER);

        setLayout(new BorderLayout());
        add(tabbedPane, BorderLayout.CENTER);
        add(bottomPanel, BorderLayout.SOUTH);
    }

    private JPanel createKeyPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(new EmptyBorder(15, 15, 15, 15));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JTextField userNameField = new JTextField("alice", 20);
        JTextField outputDirField = new JTextField(25);
        JButton browseDirBtn = new JButton("Pilih Folder");
        JButton generateBtn = new JButton("Generate RSA-2048 Key Pair");

        browseDirBtn.addActionListener(e -> chooseDirectory(outputDirField));
        generateBtn.addActionListener(e -> {
            String name = userNameField.getText().trim();
            String dir = outputDirField.getText().trim();
            if (name.isEmpty() || dir.isEmpty()) {
                showError("Nama pengguna dan folder tujuan wajib diisi.");
                return;
            }
            try {
                KeyPair kp = KeyManager.generateRSAKeyPair();
                Path pubPath = Path.of(dir, name + "_public.pem");
                Path privPath = Path.of(dir, name + "_private.pem");
                KeyManager.savePublicKey(kp.getPublic(), pubPath);
                KeyManager.savePrivateKey(kp.getPrivate(), privPath);
                log("Berhasil membuat kunci RSA-2048:");
                log("  Public Key : " + pubPath);
                log("  Private Key: " + privPath + " (JANGAN BAGIKAN!)");
                JOptionPane.showMessageDialog(this, "Pasangan kunci berhasil dibuat!");
            } catch (Exception ex) {
                showError("Gagal membuat kunci: " + ex.getMessage());
            }
        });

        gbc.gridx = 0; gbc.gridy = 0; panel.add(new JLabel("Nama Pemilik Kunci:"), gbc);
        gbc.gridx = 1; gbc.gridwidth = 2; panel.add(userNameField, gbc);

        gbc.gridx = 0; gbc.gridy = 1; gbc.gridwidth = 1; panel.add(new JLabel("Folder Penyimpanan:"), gbc);
        gbc.gridx = 1; panel.add(outputDirField, gbc);
        gbc.gridx = 2; panel.add(browseDirBtn, gbc);

        gbc.gridx = 1; gbc.gridy = 2; gbc.gridwidth = 2; panel.add(generateBtn, gbc);

        return panel;
    }

    private JPanel createEncryptPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(new EmptyBorder(15, 15, 15, 15));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JTextField inputFileField = new JTextField(25);
        JTextField recipientPubField = new JTextField(25);
        JTextField senderPrivField = new JTextField(25);
        JTextField outputSfsField = new JTextField(25);

        JButton btnIn = new JButton("Pilih File");
        JButton btnPub = new JButton("Pilih .pem");
        JButton btnPriv = new JButton("Pilih .pem");
        JButton btnOut = new JButton("Simpan Sebagai");
        JButton encryptBtn = new JButton("Enkripsi & Tandatangani (.sfs)");

        btnIn.addActionListener(e -> chooseFile(inputFileField, false));
        btnPub.addActionListener(e -> chooseFile(recipientPubField, false));
        btnPriv.addActionListener(e -> chooseFile(senderPrivField, false));
        btnOut.addActionListener(e -> chooseFile(outputSfsField, true));

        encryptBtn.addActionListener(e -> {
            if (inputFileField.getText().isEmpty() || recipientPubField.getText().isEmpty()
                    || senderPrivField.getText().isEmpty() || outputSfsField.getText().isEmpty()) {
                showError("Semua field enkripsi wajib diisi.");
                return;
            }
            encryptBtn.setEnabled(false);
            progressBar.setValue(0);

            new SwingWorker<String, Integer>() {
                @Override
                protected String doInBackground() throws Exception {
                    PublicKey recPub = KeyManager.loadPublicKey(Path.of(recipientPubField.getText()));
                    PrivateKey sendPriv = KeyManager.loadPrivateKey(Path.of(senderPrivField.getText()));
                    String outPath = outputSfsField.getText();
                    if (!outPath.endsWith(".sfs")) {
                        outPath += ".sfs";
                    }

                    return SecureFileService.encryptFile(
                            Path.of(inputFileField.getText()),
                            Path.of(outPath),
                            recPub, sendPriv,
                            this::publish
                    );
                }

                @Override
                protected void process(java.util.List<Integer> chunks) {
                    progressBar.setValue(chunks.get(chunks.size() - 1));
                }

                @Override
                protected void done() {
                    encryptBtn.setEnabled(true);
                    try {
                        String hash = get();
                        progressBar.setValue(100);
                        log("ENKRIPSI SUKSES! SHA-256 asli: " + hash);
                        JOptionPane.showMessageDialog(MainFrame.this, "File berhasil dienkripsi!");
                    } catch (Exception ex) {
                        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                        log("ENKRIPSI GAGAL: " + cause.getMessage());
                        showError("Enkripsi gagal: " + cause.getMessage());
                    }
                }
            }.execute();
        });

        addRow(panel, gbc, 0, "File Asli:", inputFileField, btnIn);
        addRow(panel, gbc, 1, "Public Key Penerima:", recipientPubField, btnPub);
        addRow(panel, gbc, 2, "Private Key Pengirim:", senderPrivField, btnPriv);
        addRow(panel, gbc, 3, "Output File (.sfs):", outputSfsField, btnOut);

        gbc.gridx = 1; gbc.gridy = 4; gbc.gridwidth = 2;
        panel.add(encryptBtn, gbc);

        return panel;
    }

    private JPanel createDecryptPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(new EmptyBorder(15, 15, 15, 15));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(6, 6, 6, 6);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        JTextField sfsFileField = new JTextField(25);
        JTextField recipientPrivField = new JTextField(25);
        JTextField senderPubField = new JTextField(25);
        JTextField outputDirField = new JTextField(25);

        JButton btnSfs = new JButton("Pilih .sfs");
        JButton btnPriv = new JButton("Pilih .pem");
        JButton btnPub = new JButton("Pilih .pem");
        JButton btnDir = new JButton("Pilih Folder");
        JButton decryptBtn = new JButton("Dekripsi & Verifikasi");

        btnSfs.addActionListener(e -> chooseFile(sfsFileField, false));
        btnPriv.addActionListener(e -> chooseFile(recipientPrivField, false));
        btnPub.addActionListener(e -> chooseFile(senderPubField, false));
        btnDir.addActionListener(e -> chooseDirectory(outputDirField));

        decryptBtn.addActionListener(e -> {
            if (sfsFileField.getText().isEmpty() || recipientPrivField.getText().isEmpty()
                    || senderPubField.getText().isEmpty() || outputDirField.getText().isEmpty()) {
                showError("Semua field dekripsi wajib diisi.");
                return;
            }
            decryptBtn.setEnabled(false);
            progressBar.setValue(0);

            new SwingWorker<SecureFileService.DecryptResult, Integer>() {
                @Override
                protected SecureFileService.DecryptResult doInBackground() throws Exception {
                    PrivateKey recPriv = KeyManager.loadPrivateKey(Path.of(recipientPrivField.getText()));
                    PublicKey sendPub = KeyManager.loadPublicKey(Path.of(senderPubField.getText()));
                    return SecureFileService.decryptFile(
                            Path.of(sfsFileField.getText()),
                            Path.of(outputDirField.getText()),
                            recPriv, sendPub,
                            this::publish
                    );
                }

                @Override
                protected void process(java.util.List<Integer> chunks) {
                    progressBar.setValue(chunks.get(chunks.size() - 1));
                }

                @Override
                protected void done() {
                    decryptBtn.setEnabled(true);
                    try {
                        SecureFileService.DecryptResult res = get();
                        progressBar.setValue(100);
                        log("DEKRIPSI & VERIFIKASI SUKSES!");
                        log("  File tersimpan : " + res.outputFile);
                        log("  SHA-256 Cocok  : " + res.sha256Hex);
                        log("  Signature Valid: " + res.signatureValid);
                        JOptionPane.showMessageDialog(MainFrame.this, "Dekripsi & verifikasi berhasil!");
                    } catch (Exception ex) {
                        Throwable cause = ex.getCause() != null ? ex.getCause() : ex;
                        log("DEKRIPSI DITOLAK: " + cause.getClass().getSimpleName() + " - " + cause.getMessage());
                        showError("Dekripsi ditolak!\nAlasan: " + cause.getMessage());
                    }
                }
            }.execute();
        });

        addRow(panel, gbc, 0, "File Terenkripsi (.sfs):", sfsFileField, btnSfs);
        addRow(panel, gbc, 1, "Private Key Penerima:", recipientPrivField, btnPriv);
        addRow(panel, gbc, 2, "Public Key Pengirim:", senderPubField, btnPub);
        addRow(panel, gbc, 3, "Folder Output:", outputDirField, btnDir);

        gbc.gridx = 1; gbc.gridy = 4; gbc.gridwidth = 2;
        panel.add(decryptBtn, gbc);

        return panel;
    }

    private void addRow(JPanel panel, GridBagConstraints gbc, int row, String label, JTextField field, JButton btn) {
        gbc.gridy = row;
        gbc.gridwidth = 1;
        gbc.gridx = 0; panel.add(new JLabel(label), gbc);
        gbc.gridx = 1; panel.add(field, gbc);
        gbc.gridx = 2; panel.add(btn, gbc);
    }

    private void chooseFile(JTextField target, boolean saveDialog) {
        JFileChooser chooser = new JFileChooser();
        int res = saveDialog ? chooser.showSaveDialog(this) : chooser.showOpenDialog(this);
        if (res == JFileChooser.APPROVE_OPTION) {
            target.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private void chooseDirectory(JTextField target) {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            File dir = chooser.getSelectedFile();
            target.setText(dir.getAbsolutePath());
        }
    }

    private void log(String message) {
        logArea.append(message + "\n");
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }

    private void showError(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Error", JOptionPane.ERROR_MESSAGE);
    }
}
