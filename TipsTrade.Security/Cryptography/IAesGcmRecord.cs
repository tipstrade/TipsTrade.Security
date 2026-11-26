namespace TipsTrade.Security.Cryptography {
  /// <summary>
  /// Defines a record that can be serialized to and from a string representation of an AES-GCM encrypted record.
  /// </summary>
  public interface IAesGcmRecord {
    /// <summary>
    /// Gets the ciphertext of the record.
    /// </summary>
    byte[] Ciphertext { get; set; }

    /// <summary>
    /// Gets the nonce of the record.
    /// </summary>
    byte[] Nonce { get; set; }

    /// <summary>
    /// Gets the authentication tag of the record.
    /// </summary>
    byte[] Tag { get; set; }
  }
}
