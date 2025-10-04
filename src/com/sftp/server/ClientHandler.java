package com.sftp.server;

import com.sftp.crypto.AesCipher;
import com.sftp.crypto.HmacManager;
import com.sftp.crypto.RsaKeyManager;
import com.sftp.crypto.RsaKeyManager.KeyPair;
import java.io.*;
import java.math.BigInteger;
import java.net.Socket;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Handles communication for a single client session. Implements the Runnable 
 * interface to be executed by the Server's Thread Pool, demonstrating concurrency.
 */
public class ClientHandler implements Runnable {

    private final Socket clientSocket;
    private final KeyPair serverRsaKeyPair;
    private SecretKey sessionKey;

    public ClientHandler(Socket socket, KeyPair serverRsaKeyPair) {
        this.clientSocket = socket;
        this.serverRsaKeyPair = serverRsaKeyPair;
    }

    @Override
    public void run() {
        // --- Concurrency: This code runs on a dedicated thread ---
        try (
            ObjectOutputStream oos = new ObjectOutputStream(clientSocket.getOutputStream());
            ObjectInputStream ois = new ObjectInputStream(clientSocket.getInputStream())
        ) {
            System.out.println("Handler thread " + Thread.currentThread().getName() + ": Starting secure handshake...");
            
            // 1. Execute the Secure Handshake Protocol
            performHandshake(oos, ois);
            
            // 2. Execute Encrypted File Transfer
            if (sessionKey != null) {
                receiveFile(ois);
            }
            
        } catch (Exception e) {
            System.err.println("Handler thread " + Thread.currentThread().getName() + 
                               " encountered an error: " + e.getMessage());
        } finally {
            try {
                clientSocket.close();
                System.out.println("Handler thread " + Thread.currentThread().getName() + ": Connection closed.");
            } catch (IOException e) {
                System.err.println("Error closing socket: " + e.getMessage());
            }
        }
    }
    
    /**
     * Executes the critical Key Exchange protocol (Server side).
     * Sends Public Key, receives and decrypts the AES Session Key.
     */
    private void performHandshake(ObjectOutputStream oos, ObjectInputStream ois) throws Exception {
        // --- A. Server Hello: Send Public Key (e, N) to Client ---
        System.out.println("Server sending Public Key (e, N)...");
        oos.writeObject(serverRsaKeyPair.publicKey);
        oos.writeObject(serverRsaKeyPair.modulus);
        oos.flush();
        
        // --- D. Key Decryption: Receive Encrypted Session Key ---
        System.out.println("Server awaiting encrypted Session Key from client...");
        
        Object encryptedKeyObject = ois.readObject();
        
        if (encryptedKeyObject instanceof byte[] encryptedKeyBytes) {
            // Convert byte array to BigInteger for RSA decryption
            BigInteger encryptedSessionKey = new BigInteger(encryptedKeyBytes);
            
            // 1. Decrypt the key using the Server's PRIVATE KEY (d, N)
            BigInteger decryptedKeyBigInt = RsaKeyManager.decrypt(
                encryptedSessionKey, 
                serverRsaKeyPair.privateKey, 
                serverRsaKeyPair.modulus
            );
            
            // 2. Reconstruct the SecretKey object from its decrypted byte[]
            byte[] sessionKeyBytes = decryptedKeyBigInt.toByteArray();
            
            // CRITICAL: Trim leading zero byte sometimes added by BigInteger to represent positive sign
            if (sessionKeyBytes.length > 32 && sessionKeyBytes[0] == 0x00) {
                 sessionKeyBytes = java.util.Arrays.copyOfRange(sessionKeyBytes, 1, sessionKeyBytes.length);
            }
            
            if (sessionKeyBytes.length != 32) {
                throw new Exception("Decrypted key size mismatch: Expected 32 bytes, got " + sessionKeyBytes.length);
            }

            this.sessionKey = new SecretKeySpec(sessionKeyBytes, "AES");
            
            System.out.println("Session Key Decrypted successfully! Session established.");

        } else {
            throw new Exception("Received unexpected object type during key exchange.");
        }
    }
    
    /**
     * Receives the encrypted file, decrypts it chunk by chunk, 
     * calculates the HMAC, and verifies the file integrity.
     */
    private void receiveFile(ObjectInputStream ois) throws Exception {
        System.out.println("\n--- Starting Encrypted File Reception ---");

        // 1. Receive File Metadata
        String fileName = (String) ois.readObject();
        long fileSize = ois.readLong();
        long totalBytesReceived = 0;
        
        System.out.println("Receiving file: " + fileName + " (" + fileSize + " bytes)");

        // 2. Initialize HMAC for Verification
        Mac mac = HmacManager.initMac(sessionKey);
        File outputFile = new File("RECEIVED_" + fileName);
        
        try (FileOutputStream fos = new FileOutputStream(outputFile)) {
            
            while (totalBytesReceived < fileSize) {
                // A. Read the encrypted chunk length (int)
                int encryptedChunkLength = ois.readInt();
                byte[] encryptedChunk = new byte[encryptedChunkLength];
                
                // B. Read the encrypted chunk data
                // readFully ensures the entire array is read, handling network delays
                ois.readFully(encryptedChunk); 

                // C. Decrypt the chunk
                byte[] decryptedChunk = AesCipher.decrypt(encryptedChunk, sessionKey);

                // D. Write decrypted chunk to the file
                fos.write(decryptedChunk);
                
                // E. Update HMAC (on the original plaintext)
                mac.update(decryptedChunk);

                totalBytesReceived += decryptedChunk.length;
                System.out.print("\rProgress: " + (totalBytesReceived * 100 / fileSize) + "%");
            }
        }
        System.out.println("\nFile data received successfully.");

        // 3. Receive and Verify HMAC Tag
        byte[] clientHmacTag = (byte[]) ois.readObject();
        byte[] serverHmacTag = HmacManager.finalizeHmac(mac);
        
        // Cybersecurity Focus: Constant-Time Comparison
        if (MessageDigest.isEqual(clientHmacTag, serverHmacTag)) {
            System.out.println("✅ INTEGRITY CHECK PASSED: HMAC tags match.");
        } else {
            // CRITICAL: Delete the untrusted file
            System.err.println("❌ INTEGRITY CHECK FAILED: HMAC tags DO NOT match. File corrupted or tampered.");
            outputFile.delete(); 
        }
    }
}