namespace TipsTrade.Security.Cryptography {
  /// <summary>
  /// Defines a record that has a maximum ciphertext size.
  /// </summary>
  public interface IMaxCiphertextSize {
    /// <summary>
    /// Gets the maximum size of the ciphertext in bytes.
    /// </summary>
    int MaxCiphertextSize { get; set; }
  }
}
