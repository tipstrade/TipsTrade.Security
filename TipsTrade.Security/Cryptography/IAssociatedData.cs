using System.Text.Json;

namespace TipsTrade.Security.Cryptography {
  /// <summary>
  /// Defines a record that contains associated data for authenticated encryption with associated data (AEAD) algorithms.
  /// </summary>
  public interface IAssociatedData {
    /// <summary>
    /// Gets the associated data of the record.
    /// </summary>
    byte[] AssociatedData { get; set; }
  }

  /// <summary>
  /// Defines a record that contains associated data for authenticated encryption with associated data (AEAD) algorithms, where the associated data is of type <typeparamref name="T"/>.
  /// </summary>
  /// <typeparam name="T">The type of the associated data.</typeparam>
  public interface IAssociatedData<T> : IAssociatedData {
    /// <summary>
    /// Gets the associated data of the record as an object of type <typeparamref name="T"/>.
    /// </summary>
    /// <param name="options">The JSON serializer options to use during deserialization.</param>
    /// <returns>The associated data as an object of type <typeparamref name="T"/>.</returns>
    /// <remarks>
    /// The data should not be trusted until after successful decryption and authentication, as it may have been tampered with by an attacker.
    /// </remarks>
    T? GetAssociatedData(JsonSerializerOptions? options = null);

    /// <summary>
    /// Sets the associated data of the record.
    /// </summary>
    /// <param name="value">The associated data as an object of type <typeparamref name="T"/>.</param>
    /// <param name="options">The JSON serializer options to use during serialization.</param>
    void SetAssociatedData(T value, JsonSerializerOptions? options = null);
  }
}
