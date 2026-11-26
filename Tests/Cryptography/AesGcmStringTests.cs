using TipsTrade.Security.Cryptography;

namespace Tests.Cryptography;

[TestFixture]
public class AesGcmStringTests {
  private static readonly byte[] Nonce = Enumerable.Range(1, 12).Select(value => (byte)value).ToArray();
  private static readonly byte[] Ciphertext = [13, 14, 15];
  private static readonly byte[] Tag = Enumerable.Range(16, 16).Select(value => (byte)value).ToArray();

  [Test]
  public void DefaultConstructor_InitializesValidDefaults() {
    var record = new AesGcmString();

    Assert.Multiple(() => {
      Assert.That(record.Nonce, Has.Length.EqualTo(12));
      Assert.That(record.Ciphertext, Is.Empty);
      Assert.That(record.Tag, Has.Length.EqualTo(16));
      Assert.That(record.MaxCiphertextSize, Is.EqualTo(int.MaxValue));
    });
  }

  [Test]
  public void Constructor_AssignsProvidedArrays() {
    var record = new AesGcmString(Nonce, Ciphertext, Tag);

    Assert.Multiple(() => {
      Assert.That(record.Nonce, Is.SameAs(Nonce));
      Assert.That(record.Ciphertext, Is.SameAs(Ciphertext));
      Assert.That(record.Tag, Is.SameAs(Tag));
    });
  }

  [TestCase(0)]
  [TestCase(1)]
  [TestCase(2)]
  public void Constructor_WithNullArray_Throws(int argumentIndex) {
    byte[]?[] arguments = [Nonce, Ciphertext, Tag];
    arguments[argumentIndex] = null;

    Assert.Throws<ArgumentNullException>(() => new AesGcmString(arguments[0]!, arguments[1]!, arguments[2]!));
  }

  [Test]
  public void StringConversion_RoundTripsAllFields() {
    var original = new AesGcmString(Nonce, Ciphertext, Tag);

    string encoded = original;
    AesGcmString parsed = encoded;

    Assert.Multiple(() => {
      Assert.That(encoded, Is.EqualTo($"{Convert.ToBase64String(Nonce)}.{Convert.ToBase64String(Ciphertext)}.{Convert.ToBase64String(Tag)}"));
      Assert.That(parsed.Nonce, Is.EqualTo(Nonce));
      Assert.That(parsed.Ciphertext, Is.EqualTo(Ciphertext));
      Assert.That(parsed.Tag, Is.EqualTo(Tag));
    });
  }

  [Test]
  public void StringConversion_WithNullInput_Throws() {
    Assert.Throws<ArgumentNullException>(() => { AesGcmString _ = (string)null!; });
  }

  [TestCase("")]
  [TestCase("one.two")]
  [TestCase("one.two.three.four")]
  public void StringConversion_WithWrongPartCount_Throws(string value) {
    Assert.Throws<FormatException>(() => { AesGcmString _ = value; });
  }

  [Test]
  public void StringConversion_WithInvalidBase64_Throws() {
    Assert.Throws<FormatException>(() => { AesGcmString _ = "!.AA==.AA=="; });
  }
}
