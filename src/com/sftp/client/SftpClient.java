package com.sftp.client;

import com.sftp.crypto.AesCipher;
import com.sftp.crypto.RsaKeyManager;
import com.sftp.crypto.HmacManager; 
import java.io.*;
import java.math.BigInteger;
import java.net.Socket;

import javax.crypto.Mac; 
import javax.crypto.SecretKey;
import java.util.Arrays;

public class SftpClient {

    private static final String SERVER_HOST = "localhost";
    private static final int SERVER_PORT = 2222;
    private SecretKey sessionKey;
    private BigInteger serverPublicKey;
    private BigInteger serverModulus;
    
    // File to be transferred
    private static final String FILE_TO_SEND = "test_file.txt"; 

    public static void main(String[] args) {
        // Create a dummy file for testing purposes
        createDummyFile(FILE_TO_SEND);
        
        SftpClient client = new SftpClient();
        client.startClient();
    }

    public void startClient() {
        System.out.println("Starting SFTP-like Client...");
        
        try (
            // 1. Establish the TCP connection
            Socket socket = new Socket(SERVER_HOST, SERVER_PORT);
            ObjectOutputStream oos = new ObjectOutputStream(socket.getOutputStream());
            ObjectInputStream ois = new ObjectInputStream(socket.getInputStream())
        ) {
            System.out.println("Client connected to " + SERVER_HOST + ":" + SERVER_PORT);

            // 2. Execute the Secure Handshake
            performHandshake(oos, ois);

            // 3. (Next Sprint): Execute Encrypted File Transfer
            if (sessionKey != null) {
                sendFile(oos);
                System.out.println("File transfer complete.");
            }

        } catch (Exception e) {
            System.err.println("Client error: " + e.getMessage());
            // e.printStackTrace(); // Uncomment for full debugging
        }
    }
    
    /**
     * Executes the critical Key Exchange protocol (Client side: Receive Public Key, Encrypt Session Key).
     */
    private void performHandshake(ObjectOutputStream oos, ObjectInputStream ois) throws Exception {
        // --- A. Receive Server Hello: Get Public Key (e, N) ---
        System.out.println("Client awaiting Server Public Key...");
        
        // Note: We cast the read Object to BigInteger, relying on the Server's write order.
        this.serverPublicKey = (BigInteger) ois.readObject();
        this.serverModulus = (BigInteger) ois.readObject();
        
        System.out.println("Server Public Key received. Modulus size: " + 
                           this.serverModulus.bitLength() + " bits.");

        // --- B. Generate AES Session Key (SK) ---
        this.sessionKey = AesCipher.generateRandomKey();
        byte[] sessionKeyBytes = this.sessionKey.getEncoded();
        
        // --- C. Encrypt SK using the Server's RSA Public Key (e, N) ---
        // The AES key (byte array) must be converted to BigInteger for RSA operation.
        // The array is padded with a leading 0x00 byte to ensure it's positive.
        byte[] paddedKeyBytes = new byte[sessionKeyBytes.length + 1];
        System.arraycopy(sessionKeyBytes, 0, paddedKeyBytes, 1, sessionKeyBytes.length);

        BigInteger keyAsBigInt = new BigInteger(paddedKeyBytes);
        
        BigInteger encryptedSessionKey = RsaKeyManager.encrypt(
            keyAsBigInt, 
            this.serverPublicKey, 
            this.serverModulus
        );
        
        // Convert the encrypted BigInteger back to a byte array for network transmission
        byte[] encryptedKeyBytes = encryptedSessionKey.toByteArray();

        // 3. Send the encrypted Session Key to the Server
        System.out.println("Client sending encrypted Session Key...");
        oos.writeObject(encryptedKeyBytes);
        oos.flush();
        
        System.out.println("Handshake complete. Shared Secret (Session Key) established.");
    }
    
    /**
     * Placeholder for the next sprint's file transfer logic.
     */
    // Inside SftpClient.java

private void sendFile(ObjectOutputStream oos) throws Exception {
    System.out.println("\n--- Starting Encrypted File Transfer ---");
    File file = new File(FILE_TO_SEND);
    
    // 1. Send File Metadata (Filename and Size)
    // The server needs to know the filename and size to prepare for reception.
    oos.writeObject(file.getName());
    oos.writeLong(file.length());
    oos.flush();

    // 2. Initialize HMAC for Data Integrity Check
    // Cybersecurity Focus: The Mac object will process the *original* plaintext data.
    Mac mac = HmacManager.initMac(sessionKey);
    
    // Use a try-with-resources block for reliable file handling
    try (FileInputStream fis = new FileInputStream(file)) {
        byte[] buffer = new byte[4096]; // Chunk size for file transfer
        int bytesRead;
        long totalBytesSent = 0;

        while ((bytesRead = fis.read(buffer)) > 0) {
            // Update HMAC before encryption (on the original plaintext data)
            mac.update(buffer, 0, bytesRead);
            
            // AES Encrypt the data chunk using the session key
            byte[] chunk = Arrays.copyOfRange(buffer, 0, bytesRead);
            byte[] encryptedChunk = AesCipher.encrypt(chunk, sessionKey);
            
            // 3. Send the encrypted chunk length and the chunk itself
            oos.writeInt(encryptedChunk.length);
            oos.write(encryptedChunk);
            oos.flush();
            
            totalBytesSent += bytesRead;
            System.out.print("\rProgress: " + (totalBytesSent * 100 / file.length()) + "%");
        }
    }
    System.out.println("\nFile data sent successfully.");

    // 4. Finalize and Send HMAC Tag
    // Cybersecurity Focus: Send the final authentication tag to the server.
    byte[] finalHmacTag = HmacManager.finalizeHmac(mac);
    oos.writeObject(finalHmacTag);
    oos.flush();
    System.out.println("HMAC tag sent. Transfer complete.");
}
    
    /**
     * Helper method to create a test file.
     */
    private static void createDummyFile(String filename) {
        File file = new File(filename);
        if (file.exists()) return; 

        try (PrintWriter writer = new PrintWriter(file)) {
            writer.println("This is the secret file content.");
            writer.println("It proves the SFTP implementation is working.");
            writer.println("The key is " + Arrays.toString(AesCipher.generateRandomKey().getEncoded()));
            System.out.println("Created dummy file: " + filename);
        } catch (Exception e) {
            System.err.println("Could not create dummy file: " + e.getMessage());
        }
    }
}