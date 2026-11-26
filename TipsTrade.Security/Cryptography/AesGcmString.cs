using System.Text;
using System.Text.Json;

namespace TipsTrade.Security.Cryptography {
  /// <summary>
  /// Defines a record that can be serialized to and from a string representation of an AES-GCM encrypted record.
  /// </summary>
  /// <remarks>
  /// The string representation of the record is in the format of Nonce.Ciphertext.Tag, where each part is Base64 encoded.
  /// </remarks>
  public class AesGcmString : IAesGcmRecord, IMaxCiphertextSize {
    /// <inheritdoc/>
    public byte[] Ciphertext { get; set; } = [];

    /// <inheritdoc/>
    public byte[] Nonce { get; set; } = new byte[12];

    /// <inheritdoc/>
    public byte[] Tag { get; set; } = new byte[16];

    /// <inheritdoc/>
    public int MaxCiphertextSize { get; set; } = int.MaxValue;

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmString"/> class.
    /// </summary>
    public AesGcmString() { }

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmString"/> class with the specified nonce, ciphertext, and tag.
    /// </summary>
    /// <param name="nonce">The nonce of the record.</param>
    /// <param name="ciphertext">The ciphertext of the record.</param>
    /// <param name="tag">The authentication tag of the record.</param>
    public AesGcmString(byte[] nonce, byte[] ciphertext, byte[] tag) {
      ArgumentNullException.ThrowIfNull(nonce);
      ArgumentNullException.ThrowIfNull(ciphertext);
      ArgumentNullException.ThrowIfNull(tag);

      Nonce = nonce;
      Ciphertext = ciphertext;
      Tag = tag;
    }

    /// <summary>
    /// Returns a string representation of the record in the format of Nonce.Ciphertext.Tag, where each part is Base64 encoded.
    /// </summary>
    public override string ToString() {
      return $"{Convert.ToBase64String(Nonce)}.{Convert.ToBase64String(Ciphertext)}.{Convert.ToBase64String(Tag)}";
    }

    /// <summary>
    /// Defines an implicit conversion from <see cref="AesGcmString"/> to <see cref="string"/>.
    /// </summary>
    public static implicit operator string(AesGcmString value) => value.ToString();

    /// <summary>
    /// Defines an implicit conversion from <see cref="string"/> to <see cref="AesGcmString"/>.
    /// </summary>
    public static implicit operator AesGcmString(string value) {
      ArgumentNullException.ThrowIfNull(value);

      var parts = value.Split(".");

      if (parts.Length != 3) {
        throw new FormatException("The input string is not in the expected format. Expected 3 parts separated by '.'");
      }

      return new AesGcmString(
        nonce: Convert.FromBase64String(parts[0]),
        ciphertext: Convert.FromBase64String(parts[1]),
        tag: Convert.FromBase64String(parts[2])
        );
    }
  }

  /// <summary>
  /// Defines a record that can be serialized to and from a string representation of an AES-GCM encrypted record with associated data.
  /// </summary>
  /// <typeparam name="T">The type of the associated data.</typeparam>
  /// <remarks>
  /// The string representation of the record is in the format of Nonce.Ciphertext.Tag.AssociatedData, where each part is Base64 encoded.
  /// </remarks>
  public class AesGcmString<T> : AesGcmString, IAssociatedData<T> {
    /// <inheritdoc/>
    public byte[] AssociatedData { get; set; } = [];

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmString{T}"/> class.
    /// </summary>
    public AesGcmString() { }

    /// <summary>
    /// Initializes a new instance of the <see cref="AesGcmString{T}"/> class with the specified nonce, ciphertext, tag, and associated data.
    /// </summary>
    /// <param name="nonce">The nonce of the record.</param>
    /// <param name="ciphertext">The ciphertext of the record.</param>
    /// <param name="tag">The authentication tag of the record.</param>
    /// <param name="associatedData">The associated data of the record.</param>
    public AesGcmString(byte[] nonce, byte[] ciphertext, byte[] tag, byte[] associatedData) : base(nonce, ciphertext, tag) {
      ArgumentNullException.ThrowIfNull(associatedData);

      AssociatedData = associatedData;
    }

    /// <inheritdoc/>
    public virtual T? GetAssociatedData(JsonSerializerOptions? options = null) {
      return JsonSerializer.Deserialize<T>(Encoding.UTF8.GetString(AssociatedData), options);
    }

    /// <inheritdoc/>
    public virtual void SetAssociatedData(T value, JsonSerializerOptions? options = null) {
      AssociatedData = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(value, options));
    }

    /// <summary>
    /// Returns a string representation of the record in the format of Nonce.Ciphertext.Tag.AssociatedData, where each part is Base64 encoded.
    /// </summary>
    public override string ToString() {
      return $"{Convert.ToBase64String(Nonce)}.{Convert.ToBase64String(Ciphertext)}.{Convert.ToBase64String(Tag)}.{Convert.ToBase64String(AssociatedData)}";
    }

    /// <summary>
    /// Defines an implicit conversion from <see cref="AesGcmString{T}"/> to <see cref="string"/>.
    /// </summary>
    public static implicit operator string(AesGcmString<T> value) => value.ToString();

    /// <summary>
    /// Defines an implicit conversion from <see cref="string"/> to <see cref="AesGcmString{T}"/>.
    /// </summary>
    /// <param name="value">The string representation of the <see cref="AesGcmString{T}"/>.</param>
    public static implicit operator AesGcmString<T>(string value) {
      ArgumentNullException.ThrowIfNull(value);
 
      var parts = value.Split(".");

      if (parts.Length != 4) {
        throw new FormatException("The input string is not in the expected format. Expected 4 parts separated by '.'");
      }

      return new AesGcmString<T>(
        nonce: Convert.FromBase64String(parts[0]),
        ciphertext: Convert.FromBase64String(parts[1]),
        tag: Convert.FromBase64String(parts[2]),
        associatedData: Convert.FromBase64String(parts[3])
        );
    }
  }
}
