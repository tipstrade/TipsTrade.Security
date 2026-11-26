using System.Security.Cryptography;
using System.Text.Json;
using TipsTrade.Security.Cryptography;

namespace Tests.Cryptography;

[TestFixture]
public class EncryptionTests {
  private static readonly byte[] Key = Enumerable.Range(1, 32).Select(value => (byte)value).ToArray();

  private sealed record Payload(string Message, int Number);
  private sealed record Metadata(string Tenant);

  [TestCase(16)]
  [TestCase(24)]
  [TestCase(32)]
  public void EncryptAndDecrypt_Bytes_RoundTripsForEveryKeySize(int keySize) {
    byte[] plaintext = [0, 1, 2, 127, 128, 255];
    byte[] key = Key[..keySize];
    var record = new PlainRecord();

    var result = record.Encrypt(plaintext, key);

    Assert.Multiple(() => {
      Assert.That(result, Is.SameAs(record));
      Assert.That(record.Ciphertext, Is.Not.EqualTo(plaintext));
      Assert.That(record.Decrypt(key), Is.EqualTo(plaintext));
    });
  }

  [Test]
  public void EncryptAndDecrypt_String_RoundTripsUtf8() {
    const string plaintext = "Confidential 🔐 data";
    var record = new AesGcmString();

    record.Encrypt(plaintext, Key);

    Assert.That(record.DecryptAsString(Key), Is.EqualTo(plaintext));
  }

  [Test]
  public void EncryptAndDecrypt_Object_UsesSerializerOptions() {
    var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    var expected = new Payload("value", 42);
    var record = new AesGcmString();

    record.Encrypt(expected, Key, options);
    var actual = record.Decrypt<Payload>(Key, options);

    Assert.That(actual, Is.EqualTo(expected));
  }

  [Test]
  public void DecryptObject_WhenJsonIsNull_Throws() {
    var record = new AesGcmString().Encrypt("null", Key);

    var exception = Assert.Throws<InvalidOperationException>(() => record.Decrypt<Payload>(Key));

    Assert.That(exception!.Message, Is.EqualTo("Unable to deserialize the decrypted record."));
  }

  [Test]
  public void AssociatedData_IsAuthenticatedAndSurvivesStringConversion() {
    var metadata = new Metadata("tenant-7");
    var record = new AesGcmString<Metadata>();
    record.SetAssociatedData(metadata);
    record.Encrypt("secret", Key);

    string encoded = record;
    AesGcmString<Metadata> parsed = encoded;

    Assert.Multiple(() => {
      Assert.That(parsed.DecryptAsString(Key), Is.EqualTo("secret"));
      Assert.That(parsed.GetAssociatedData(), Is.EqualTo(metadata));
    });
  }

  [Test]
  public void Decrypt_WhenAssociatedDataWasTamperedWith_Throws() {
    var record = new AesGcmString<Metadata>();
    record.SetAssociatedData(new Metadata("tenant-7"));
    record.Encrypt("secret", Key);
    record.AssociatedData[0] ^= 1;

    Assert.Throws<AuthenticationTagMismatchException>(() => record.Decrypt(Key));
  }

  [TestCase("ciphertext")]
  [TestCase("tag")]
  public void Decrypt_WhenEncryptedRecordWasTamperedWith_Throws(string field) {
    var record = new AesGcmString().Encrypt("secret", Key);
    (field == "ciphertext" ? record.Ciphertext : record.Tag)[0] ^= 1;

    Assert.Throws<AuthenticationTagMismatchException>(() => record.Decrypt(Key));
  }

  [Test]
  public void Encrypt_WhenPlaintextExceedsMaximum_Throws() {
    var record = new AesGcmString { MaxCiphertextSize = 2 };

    var exception = Assert.Throws<CryptographicException>(() => record.Encrypt(new byte[3], Key));

    Assert.That(exception!.Message, Does.Contain("plaintext size exceeds"));
  }

  [Test]
  public void Decrypt_WhenCiphertextExceedsMaximum_Throws() {
    var record = new AesGcmString { Ciphertext = new byte[3], MaxCiphertextSize = 2 };

    var exception = Assert.Throws<CryptographicException>(() => record.Decrypt(Key));

    Assert.That(exception!.Message, Does.Contain("ciphertext size exceeds"));
  }

  [Test]
  public void Encrypt_WithNullPlaintext_Throws() {
    Assert.Throws<ArgumentNullException>(() => new AesGcmString().Encrypt((byte[])null!, Key));
  }

  [Test]
  public void Encrypt_WithNullString_Throws() {
    Assert.Throws<ArgumentNullException>(() => new AesGcmString().Encrypt((string)null!, Key));
  }

  [Test]
  public void Encrypt_WithNullKey_Throws() {
    Assert.Throws<ArgumentNullException>(() => new AesGcmString().Encrypt([], null!));
  }

  [Test]
  public void Decrypt_WithNullKey_Throws() {
    Assert.Throws<ArgumentNullException>(() => new AesGcmString().Decrypt(null!));
  }

  [TestCase(0)]
  [TestCase(15)]
  [TestCase(17)]
  [TestCase(33)]
  public void Encrypt_WithInvalidKeySize_Throws(int keySize) {
    var exception = Assert.Throws<CryptographicException>(() => new AesGcmString().Encrypt([], new byte[keySize]));

    Assert.That(exception!.Message, Does.Contain("key size is invalid"));
  }

  [TestCase("Ciphertext")]
  [TestCase("Nonce")]
  [TestCase("Tag")]
  [TestCase("AssociatedData")]
  public void Encrypt_WithNullRecordProperty_Throws(string property) {
    var record = new AesGcmString<Metadata>();
    switch (property) {
      case "Ciphertext": record.Ciphertext = null!; break;
      case "Nonce": record.Nonce = null!; break;
      case "Tag": record.Tag = null!; break;
      case "AssociatedData": record.AssociatedData = null!; break;
    }

    var exception = Assert.Throws<CryptographicException>(() => record.Encrypt([], Key));

    Assert.That(exception!.Message, Does.Contain(property switch {
      "Ciphertext" => "ciphertext is null",
      "Nonce" => "nonce is null",
      "Tag" => "authentication tag is null",
      _ => "associated data is null"
    }));
  }

  [TestCase(0)]
  [TestCase(11)]
  [TestCase(13)]
  public void Encrypt_WithInvalidNonceSize_Throws(int size) {
    var record = new AesGcmString { Nonce = new byte[size] };

    var exception = Assert.Throws<CryptographicException>(() => record.Encrypt([], Key));

    Assert.That(exception!.Message, Does.Contain("nonce size is invalid"));
  }

  [TestCase(0)]
  [TestCase(11)]
  [TestCase(17)]
  public void Encrypt_WithInvalidTagSize_Throws(int size) {
    var record = new AesGcmString { Tag = new byte[size] };

    var exception = Assert.Throws<CryptographicException>(() => record.Encrypt([], Key));

    Assert.That(exception!.Message, Does.Contain("authentication tag size is invalid"));
  }

  private sealed class PlainRecord : IAesGcmRecord {
    public byte[] Ciphertext { get; set; } = [];
    public byte[] Nonce { get; set; } = new byte[12];
    public byte[] Tag { get; set; } = new byte[16];
  }
}
