package com.sftp.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.SecureRandom;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Implements the AES Symmetric Cipher for bulk data encryption.
 * Uses AES-256 in CBC mode with PKCS5Padding.
 * Critical Feature: Prepends the Initialization Vector (IV) to the ciphertext
 * for secure transmission, a key component of the SFTP-like protocol.
 */
public class AesCipher {

    private static final String ALGORITHM = "AES/CBC/PKCS5Padding";

    /**
     * Generates a cryptographically secure 256-bit AES SecretKey.
     * @return A randomly generated SecretKey.
     */
    public static SecretKey generateRandomKey() throws NoSuchAlgorithmException {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        // Initialize for 256-bit key size
        keyGen.init(256); 
        return keyGen.generateKey();
    }

    /**
     * Encrypts data using AES/CBC/PKCS5Padding, prepending the random IV to the ciphertext.
     * This combined array (IV || Ciphertext) is ready for transmission across the network.
     * * @param data The plaintext data as a byte array.
     * @param key The AES SecretKey.
     * @return A byte array containing the IV immediately followed by the ciphertext.
     */
    public static byte[] encrypt(byte[] data, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        
        // 1. Generate a random IV (16 bytes for AES block size)
        byte[] iv = new byte[cipher.getBlockSize()];
        new SecureRandom().nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        // Initialize the cipher for encryption
        cipher.init(Cipher.ENCRYPT_MODE, key, ivSpec);
        byte[] ciphertext = cipher.doFinal(data);

        // 2. Concatenate IV and Ciphertext for transport (IV || Ciphertext)
        byte[] fullEncrypted = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, fullEncrypted, 0, iv.length);
        System.arraycopy(ciphertext, 0, fullEncrypted, iv.length, ciphertext.length);

        return fullEncrypted;
    }

    /**
     * Decrypts data by first extracting the IV from the front of the byte array.
     * * @param fullEncrypted The byte array containing the IV || Ciphertext.
     * @param key The AES SecretKey.
     * @return The original plaintext data as a byte array.
     */
    public static byte[] decrypt(byte[] fullEncrypted, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        
        // 1. Determine IV length (16 bytes) and extract the IV
        int ivLength = cipher.getBlockSize();

        if (fullEncrypted.length < ivLength) {
            throw new IllegalArgumentException("Encrypted data is too short to contain IV.");
        }
        
        // Extract the IV bytes from the start of the received array
        byte[] iv = Arrays.copyOfRange(fullEncrypted, 0, ivLength);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        // 2. Extract the actual ciphertext (the remainder of the array)
        byte[] ciphertext = Arrays.copyOfRange(fullEncrypted, ivLength, fullEncrypted.length);

        // Initialize the cipher for decryption
        cipher.init(Cipher.DECRYPT_MODE, key, ivSpec);
        return cipher.doFinal(ciphertext);
    }
}