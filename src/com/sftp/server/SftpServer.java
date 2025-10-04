package com.sftp.server;

// Fix 1: Import RsaKeyManager
import com.sftp.crypto.RsaKeyManager; 

// Fix 2: Explicitly import the nested KeyPair class
import com.sftp.crypto.RsaKeyManager.KeyPair; 

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;


public class SftpServer {

    private static final int PORT = 2222;
    private static final int MAX_THREADS = 10;
    private static final int RSA_KEY_LENGTH = 2048;
    
    // The server's permanent, private RSA key pair
    private static KeyPair SERVER_RSA_KEY_PAIR;

    public static void main(String[] args) {
        System.out.println("Starting SFTP-like Server...");
        
        // 1. Generate Server's Master RSA Key Pair
        try {
            // NOTE: Using RsaKeyManager directly now
            SERVER_RSA_KEY_PAIR = RsaKeyManager.generateKeyPair(RSA_KEY_LENGTH);
            System.out.println("Server RSA " + RSA_KEY_LENGTH + "-bit key pair generated successfully.");
        } catch (Exception e) {
            System.err.println("FATAL: Failed to generate RSA keys. Exiting.");
            e.printStackTrace();
            return;
        }

        // 2. Initialize the Thread Pool (DSA/Concurrency Component)
        ExecutorService threadPool = Executors.newFixedThreadPool(MAX_THREADS);
        System.out.println("Initialized thread pool with " + MAX_THREADS + " workers.");

        // 3. Start the Server Socket Listener
        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            System.out.println("Server listening on port " + PORT + "...");

            while (true) {
                Socket clientSocket = serverSocket.accept();
                System.out.println("New client connected: " + clientSocket.getInetAddress().getHostAddress());

                // Hand off the connection to a ClientHandler thread
                Runnable handler = new ClientHandler(clientSocket, SERVER_RSA_KEY_PAIR);
                threadPool.execute(handler);
            }
        } catch (IOException e) {
            System.err.println("Server socket error: " + e.getMessage());
        } finally {
            threadPool.shutdown();
        }
    }
}