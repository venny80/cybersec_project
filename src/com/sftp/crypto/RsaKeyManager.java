package com.sftp.crypto;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Random;

/**
 * Manages RSA public and private key generation and basic encryption/decryption.
 * Uses BigInteger for all cryptographic calculations (DSA skill).
 */
public class RsaKeyManager {

    // Common Public Exponent, often F4 (65537)
    private static final BigInteger E = BigInteger.valueOf(65537);
    private static final BigInteger ONE = BigInteger.ONE;
    // Use SecureRandom for cryptographic quality randomness
    private static final Random RANDOM = new SecureRandom(); 

    // Simple inner class to hold the key pair (Good clean design)
    public static class KeyPair {
        public final BigInteger publicKey;  // 'e'
        public final BigInteger privateKey; // 'd'
        public final BigInteger modulus;    // 'N'

        public KeyPair(BigInteger e, BigInteger d, BigInteger N) {
            this.publicKey = e;
            this.privateKey = d;
            this.modulus = N;
        }
    }

    /**
     * Generates a complete RSA KeyPair based on the desired bit length.
     * @param bitLength The total key size (e.g., 512 for testing, 2048 for final).
     * @return A KeyPair object containing e, d, and N.
     */
    public static KeyPair generateKeyPair(int bitLength) {
        // 1. Generate two large, distinct primes p and q
        BigInteger p = BigInteger.probablePrime(bitLength / 2, RANDOM);
        BigInteger q = BigInteger.probablePrime(bitLength / 2, RANDOM);

        // Ensure p != q (a good practice check)
        while (p.equals(q)) {
            q = BigInteger.probablePrime(bitLength / 2, RANDOM);
        }

        // 2. Compute Modulus N = p * q
        BigInteger N = p.multiply(q);

        // 3. Compute Euler's Totient function: phi(N) = (p-1) * (q-1)
        BigInteger phiN = p.subtract(ONE).multiply(q.subtract(ONE));

        // 4. Public Exponent (e) is fixed as E (65537)
        BigInteger e = E;
        // Check condition: gcd(e, phiN) must be 1
        if (!e.gcd(phiN).equals(ONE)) {
            throw new RuntimeException("GCD(E, phiN) is not 1. Key generation failed.");
        }

        // 5. Private Exponent (d): Calculate d = e^-1 mod phi(N)
        // This is the core DSA step using BigInteger's power:
        BigInteger d = e.modInverse(phiN);

        return new KeyPair(e, d, N);
    }

    /** Encrypts the message M: C = M^e mod N */
    public static BigInteger encrypt(BigInteger message, BigInteger e, BigInteger N) {
        // M.modPow(e, N)
        return message.modPow(e, N);
    }

    /** Decrypts the ciphertext C: M = C^d mod N */
    public static BigInteger decrypt(BigInteger ciphertext, BigInteger d, BigInteger N) {
        // C.modPow(d, N)
        return ciphertext.modPow(d, N);
    }
}