using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TipsTrade.Security.Cryptography {
  /// <summary>
  /// Defines extension methods for the <see cref="IAesGcmRecord"/> interface.
  /// </summary>
  public static class ExtensionMethods {
    /// <summary>
    /// Decrypts the record and deserializes it to the specified type.
    /// </summary>
    /// <typeparam name="T">The type to deserialize the decrypted record to.</typeparam>
    /// <param name="record">The record to decrypt.</param>
    /// <param name="key">The key to use for decryption.</param>
    /// <param name="options">The JSON serializer options to use during deserialization.</param>
    /// <returns>The decrypted record deserialized to the specified type.</returns>
    /// <exception cref="InvalidOperationException">Thrown if the decrypted record cannot be deserialized to the specified type.</exception>
    public static T Decrypt<T>(this IAesGcmRecord record, byte[] key, JsonSerializerOptions? options = null) {
      return JsonSerializer.Deserialize<T>(record.DecryptAsString(key), options) ?? throw new InvalidOperationException("Unable to deserialize the decrypted record.");
    }

    /// <summary>
    /// Decrypts the record and returns the decrypted plaintext as a string.
    /// </summary>
    /// <param name="record">The record to decrypt.</param>
    /// <param name="key">The key to use for decryption.</param>
    /// <returns>The decrypted plaintext as a string.</returns>
    public static string DecryptAsString(this IAesGcmRecord record, byte[] key) {
      return Encoding.UTF8.GetString(record.Decrypt(key));
    }

    /// <summary>
    /// Decrypts the record and returns the decrypted plaintext as a byte array.
    /// </summary>
    /// <param name="record">The record to decrypt.</param>
    /// <param name="key">The key to use for decryption.</param>
    /// <returns>The decrypted plaintext as a byte array.</returns>
    public static byte[] Decrypt(this IAesGcmRecord record, byte[] key) {
      ArgumentNullException.ThrowIfNull(key);
      record.Validate(key);

      if (record is IMaxCiphertextSize maxSize && record.Ciphertext.Length > maxSize.MaxCiphertextSize) {
        throw new CryptographicException($"The ciphertext size exceeds the maximum ciphertext size of {maxSize.MaxCiphertextSize} bytes.");
      }

      using var algorithm = new AesGcm(key, record.Tag.Length);
      var plaintext = new byte[record.Ciphertext.Length];

      algorithm.Decrypt(
        record.Nonce,
        record.Ciphertext,
        record.Tag, plaintext,
        record is IAssociatedData assoc ? assoc.AssociatedData : null
        );

      return plaintext;
    }

    /// <summary>
    /// Serializes a value to JSON and encrypts it using the provided key.
    /// </summary>
    /// <remarks>Uses JsonSerializer.Serialize(value) and delegates to the string-based Encrypt
    /// overload.</remarks>
    /// <typeparam name="T">The record type that implements IAesGcmRecord.</typeparam>
    /// <typeparam name="TValue">The type of the value to serialize and encrypt.</typeparam>
    /// <param name="record">The record to encrypt.</param>
    /// <param name="value">The value to serialize to JSON before encryption.</param>
    /// <param name="key">The encryption key bytes.</param>
    /// <param name="options">The JSON serializer options to use during serialization.</param>
    /// <returns>The encrypted record.</returns>
    public static T Encrypt<T, TValue>(this T record, TValue value, byte[] key, JsonSerializerOptions? options = null) where T : IAesGcmRecord {
      return record.Encrypt(JsonSerializer.Serialize(value, options), key);
    }

    /// <summary>
    /// Encrypts a string value using the provided key and stores the result in the record.
    /// </summary>
    /// <typeparam name="T">The record type that implements IAesGcmRecord.</typeparam>
    /// <param name="record">The record to encrypt.</param>
    /// <param name="value">The string value to encrypt.</param>
    /// <param name="key">The encryption key bytes.</param>
    /// <returns>The encrypted record.</returns>
    public static T Encrypt<T>(this T record, string value, byte[] key) where T : IAesGcmRecord {
      ArgumentNullException.ThrowIfNull(value);

      return record.Encrypt(Encoding.UTF8.GetBytes(value), key);
    }

    /// <summary>
    /// Encrypts a byte array using the provided key and stores the result in the record.
    /// </summary>
    /// <typeparam name="T">The record type that implements IAesGcmRecord.</typeparam>
    /// <param name="record">The record to encrypt.</param>
    /// <param name="plaintext">The byte array to encrypt.</param>
    /// <param name="key">The encryption key bytes.</param>
    /// <returns>The encrypted record.</returns>
    public static T Encrypt<T>(this T record, byte[] plaintext, byte[] key) where T : IAesGcmRecord {
      ArgumentNullException.ThrowIfNull(plaintext);
      ArgumentNullException.ThrowIfNull(key);
      record.Validate(key);

      if (record is IMaxCiphertextSize maxSize && plaintext.Length > maxSize.MaxCiphertextSize) {
        throw new CryptographicException($"The plaintext size exceeds the maximum ciphertext size of {maxSize.MaxCiphertextSize} bytes.");
      }

      RandomNumberGenerator.Fill(record.Nonce);
      record.Ciphertext = new byte[plaintext.Length];

      using var algorithm = new AesGcm(key, record.Tag.Length);

      algorithm.Encrypt(
        record.Nonce,
        plaintext,
        record.Ciphertext,
        record.Tag,
        record is IAssociatedData assoc ? assoc.AssociatedData : null
        );

      return record;
    }

    /// <summary>
    /// Validates whether the given size is valid for the specified KeySizes.
    /// </summary>
    /// <param name="size">The KeySizes instance to validate against.</param>
    /// <param name="sizeToValidate">The size to validate.</param>
    /// <returns>True if the size is valid; otherwise, false.</returns>
    internal static bool ValidateSize(this KeySizes size, int sizeToValidate) {
      for (var value = size.MinSize; value <= size.MaxSize; value += size.SkipSize) {
        if (value == sizeToValidate) {
          return true;
        }
      }

      return false;
    }

    /// <summary>
    /// Validates the record's properties and the provided key for encryption or decryption.
    /// </summary>
    /// <param name="record">The record to validate.</param>
    /// <param name="key">The encryption key bytes.</param>
    /// <exception cref="CryptographicException"></exception>
    internal static void Validate(this IAesGcmRecord record, byte[] key) {
      ArgumentNullException.ThrowIfNull(key);

      if (key.Length != 16 && key.Length != 24 && key.Length != 32) {
        throw new CryptographicException($"The key size is invalid. Expected 16, 24, or 32 bytes, but got {key.Length} bytes.");
      } else if (record.Ciphertext == null) {
        throw new CryptographicException("The record's ciphertext is null.");
      } else if (record.Nonce == null) {
        throw new CryptographicException("The record's nonce is null.");
      } else if (!AesGcm.NonceByteSizes.ValidateSize(record.Nonce.Length)) {
        throw new CryptographicException($"The record's nonce size is invalid. Expected a valid AES-GCM nonce size, but got {record.Nonce.Length} bytes.");
      } else if (record.Tag == null) {
        throw new CryptographicException("The record's authentication tag is null.");
      } else if (!AesGcm.TagByteSizes.ValidateSize(record.Tag.Length)) {
        throw new CryptographicException($"The record's authentication tag size is invalid. Expected a valid AES-GCM tag size, but got {record.Tag.Length} bytes.");
      } else if (record is IAssociatedData assoc && assoc.AssociatedData == null) {
        throw new CryptographicException("The record's associated data is null.");
      }
    }
  }
}
