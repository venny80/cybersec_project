package com.sftp.crypto;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;

/**
 * Manages the Hash-based Message Authentication Code (HMAC) process.
 * HMAC-SHA256 is used to verify the integrity and authenticity of the file data
 * using the shared AES Session Key.
 * * DSA/Cybersec Focus: Cryptographic Hashing and Message Authentication.
 */
public class HmacManager {

    // Industry standard for HMAC with SHA-256
    private static final String HMAC_ALGORITHM = "HmacSHA256";

    /**
     * Creates and initializes a Mac object for streaming HMAC calculation.
     * The Mac object will be updated repeatedly with file chunks.
     * * @param key The AES SessionKey (used as the HMAC key).
     * @return An initialized Mac instance.
     * @throws NoSuchAlgorithmException If the algorithm is not supported.
     * @throws InvalidKeyException If the SecretKey is invalid.
     */
    public static Mac initMac(SecretKey key) throws NoSuchAlgorithmException, InvalidKeyException {
        Mac mac = Mac.getInstance(HMAC_ALGORITHM);
        // Initialize the MAC with the shared secret key
        mac.init(key); 
        return mac;
    }

    /**
     * Finalizes the HMAC calculation after all file data has been processed.
     * * @param mac The Mac instance that has been updated with all plaintext file chunks.
     * @return The final HMAC tag (byte array).
     */
    public static byte[] finalizeHmac(Mac mac) {
        // doFinal() computes the final hash and resets the Mac object
        return mac.doFinal();
    }
}
