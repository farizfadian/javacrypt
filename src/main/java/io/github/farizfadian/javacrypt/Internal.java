package io.github.farizfadian.javacrypt;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.ProviderException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Helpers shared by the encryptors. Nothing here is part of the public API. */
final class Internal {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The family's scan pattern: at least one character, up to the first closing parenthesis. */
    private static final Pattern ENC_PATTERN = Pattern.compile("ENC\\(([^)]+)\\)");

    private Internal() {
    }

    /**
     * White space as Go's {@code strings.TrimSpace} and Rust's {@code str::trim} define it (the
     * Unicode White_Space property). {@link String#trim()} differs: it also drops control characters
     * and keeps the no-break space.
     */
    static boolean isSpace(char c) {
        switch (c) {
            case '\t':
            case '\n':
            case '\u000b':
            case '\f':
            case '\r':
            case ' ':
            case '\u0085':
            case ' ':
            case ' ':
            case ' ':
            case ' ':
            case ' ':
            case ' ':
            case '　':
                return true;
            default:
                return c >= ' ' && c <= ' ';
        }
    }

    static String trimSpace(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && isSpace(s.charAt(start))) {
            start++;
        }
        while (end > start && isSpace(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(start, end);
    }

    /** Removes every leading and trailing single or double quote, like Go's {@code strings.Trim(v, "\"'")}. */
    static String trimQuotes(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && isQuote(s.charAt(start))) {
            start++;
        }
        while (end > start && isQuote(s.charAt(end - 1))) {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean isQuote(char c) {
        return c == '"' || c == '\'';
    }

    /**
     * Reads a whole text file, strictly: bytes that are not valid in {@code charset} are an error
     * instead of being replaced. A leading byte order mark is dropped.
     */
    static String readText(Path path, Charset charset) {
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(path);
        } catch (NoSuchFileException e) {
            throw JavaCryptException.io("failed to read file " + path + ": no such file", e);
        } catch (IOException e) {
            throw JavaCryptException.io("failed to read file " + path + ": " + e, e);
        }
        String text;
        try {
            text = charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            // The cause is kept, but the message names only the file: content must not leak into logs.
            throw JavaCryptException.io("failed to read file " + path + ": content is not valid " + charset.name(), e);
        }
        return text.startsWith("﻿") ? text.substring(1) : text;
    }

    /** Tells whether an already trimmed value has the {@code ENC(...)} wrapper. */
    static boolean isWrapped(String trimmed) {
        return trimmed.startsWith(JavaCrypt.ENC_PREFIX) && trimmed.endsWith(JavaCrypt.ENC_SUFFIX);
    }

    /** Trims the value, checks the wrapper and returns what is inside it, which may be empty. */
    static String unwrap(String value) {
        if (value == null) {
            throw JavaCryptException.invalidEncFormat();
        }
        String trimmed = trimSpace(value);
        if (!isWrapped(trimmed)) {
            throw JavaCryptException.invalidEncFormat();
        }
        return trimmed.substring(JavaCrypt.ENC_PREFIX.length(), trimmed.length() - JavaCrypt.ENC_SUFFIX.length());
    }

    /**
     * Replaces every {@code ENC(...)} match in {@code input} with its plaintext.
     *
     * <p>A match that cannot be decrypted stays as it is and the scan continues. When {@code lossy}
     * is false, the last such error is thrown once the whole input has been processed (GoCrypt's
     * behaviour). {@link ErrorCode#UNSUPPORTED} is thrown at once in both modes: it means this
     * runtime cannot decrypt at all, not that one value is bad.
     * The text is assembled by hand: {@code Matcher.appendReplacement} would treat
     * {@code $} and {@code \} in a decrypted value as group references.
     */
    static String decryptAll(StringEncryptor encryptor, String input, boolean lossy) {
        Objects.requireNonNull(input, "input");
        Matcher matcher = ENC_PATTERN.matcher(input);
        StringBuilder out = null;
        JavaCryptException lastError = null;
        int copied = 0;
        while (matcher.find()) {
            if (out == null) {
                out = new StringBuilder(input.length());
            }
            out.append(input, copied, matcher.start());
            String match = matcher.group();
            try {
                out.append(encryptor.decryptPrefixed(match));
            } catch (JavaCryptException e) {
                if (e.getCode() == ErrorCode.UNSUPPORTED) {
                    // Not a problem with this value: this runtime cannot decrypt any of them.
                    throw e;
                }
                lastError = e;
                out.append(match);
            }
            copied = matcher.end();
        }
        if (out == null) {
            return input;
        }
        out.append(input, copied, input.length());
        if (lastError != null && !lossy) {
            throw lastError;
        }
        return out.toString();
    }

    /** Decrypts the wrapped values of a map; the first failure aborts and names the key. */
    static Map<String, String> decryptMap(StringEncryptor encryptor, Map<String, String> map) {
        Objects.requireNonNull(map, "map");
        Map<String, String> out = new LinkedHashMap<>(Math.max(16, map.size() * 2));
        for (Map.Entry<String, String> entry : map.entrySet()) {
            String value = entry.getValue();
            if (JavaCrypt.isEncrypted(value)) {
                try {
                    value = encryptor.decryptPrefixed(value);
                } catch (JavaCryptException e) {
                    throw JavaCryptException.keyDecrypt(entry.getKey(), e);
                }
            }
            out.put(entry.getKey(), value);
        }
        return out;
    }

    static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /** Returns the UTF-8 bytes of a password, rejecting {@code null} and the empty string. */
    static byte[] requirePassword(String password) {
        if (password == null || password.isEmpty()) {
            throw JavaCryptException.emptyPassword();
        }
        return utf8(password);
    }

    /** Rejects a {@code null} or empty plaintext or ciphertext. */
    static void requireValue(String value) {
        if (value == null || value.isEmpty()) {
            throw JavaCryptException.emptyValue();
        }
    }

    static int requireIterations(int iterations) {
        if (iterations < 1) {
            throw JavaCryptException.invalidParameter("iterations must be at least 1");
        }
        return iterations;
    }

    static int requireSaltSize(int saltSize) {
        if (saltSize < 0) {
            throw JavaCryptException.invalidParameter("salt size must not be negative");
        }
        return saltSize;
    }

    /**
     * Decodes decrypted bytes as UTF-8, strictly.
     *
     * <p>{@code new String(bytes, UTF_8)} would silently replace invalid sequences with U+FFFD. Bytes
     * that are not UTF-8 mean the password or the mode was wrong, so that is "decryption failed".
     */
    static String plaintextFromUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw JavaCryptException.decryptionFailed();
        }
    }

    static String encodeBase64(byte[]... parts) {
        return Base64.getEncoder().encodeToString(concat(parts));
    }

    /**
     * Decodes standard base64 with the strictness of the rest of the family.
     *
     * <p>Like Go's decoder, CR and LF are ignored, so a value wrapped over several lines still
     * decodes. Padding is required: Go and Rust reject the unpadded form, and a value one member
     * reads must be readable by all of them. {@link Base64#getDecoder()} alone would accept it.
     */
    static byte[] decodeBase64(String encoded) {
        String compact = encoded;
        if (encoded.indexOf('\n') >= 0 || encoded.indexOf('\r') >= 0) {
            compact = encoded.replace("\r", "").replace("\n", "");
        }
        if (compact.length() % 4 != 0) {
            throw JavaCryptException.invalidBase64("input length " + compact.length() + " is not a multiple of 4");
        }
        try {
            return Base64.getDecoder().decode(compact);
        } catch (IllegalArgumentException e) {
            throw JavaCryptException.invalidBase64(e.getMessage());
        }
    }

    static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    /**
     * Creates and initializes a fresh {@link Cipher}. A new instance per call keeps the encryptors
     * thread-safe.
     *
     * @param transformation for example {@code AES/GCM/NoPadding}
     * @param mode {@link Cipher#ENCRYPT_MODE} or {@link Cipher#DECRYPT_MODE}
     * @param key the raw key; its algorithm is the first part of {@code transformation}
     * @param params the IV or GCM parameters
     */
    private static Cipher cipher(String transformation, int mode, byte[] key, AlgorithmParameterSpec params)
            throws GeneralSecurityException {
        String algorithm = transformation.substring(0, transformation.indexOf('/'));
        Cipher cipher = Cipher.getInstance(transformation);
        cipher.init(mode, new SecretKeySpec(key, algorithm), params);
        return cipher;
    }

    private static JavaCryptException unsupported(String transformation, byte[] key, Exception cause) {
        return JavaCryptException.unsupported(transformation + " with a " + (key.length * 8) + "-bit key", cause);
    }

    /**
     * Encrypts {@code input}. Encryption has no reason to fail except that this Java runtime lacks
     * the algorithm or refuses the key size, which is reported as {@link ErrorCode#UNSUPPORTED}.
     */
    static byte[] encrypt(String transformation, byte[] key, AlgorithmParameterSpec params, byte[] input) {
        try {
            return cipher(transformation, Cipher.ENCRYPT_MODE, key, params).doFinal(input);
        } catch (GeneralSecurityException | ProviderException e) {
            throw unsupported(transformation, key, e);
        }
    }

    /**
     * Decrypts {@code length} bytes of {@code input} starting at {@code offset}.
     *
     * <p>Setting up the cipher fails only if the runtime lacks the algorithm or refuses the key
     * size: {@link ErrorCode#UNSUPPORTED}, with the cause, because nothing about the input has been
     * looked at yet. Everything after that means this input cannot be decrypted (wrong password,
     * wrong mode, changed data): {@link ErrorCode#DECRYPTION_FAILED}, deliberately without a cause.
     *
     * <p>{@link ProviderException} is caught as well: it is unchecked, and JDK 17 throws it instead
     * of {@code AEADBadTagException} when a GCM input is shorter than the tag.
     */
    static byte[] decrypt(String transformation, byte[] key, AlgorithmParameterSpec params,
            byte[] input, int offset, int length) {
        Cipher cipher;
        try {
            cipher = cipher(transformation, Cipher.DECRYPT_MODE, key, params);
        } catch (GeneralSecurityException | ProviderException e) {
            throw unsupported(transformation, key, e);
        }
        try {
            return cipher.doFinal(input, offset, length);
        } catch (GeneralSecurityException | ProviderException e) {
            throw JavaCryptException.decryptionFailed();
        }
    }
}
