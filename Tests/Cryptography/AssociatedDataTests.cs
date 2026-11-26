using System.Text;
using System.Text.Json;
using TipsTrade.Security.Cryptography;

namespace Tests.Cryptography;

[TestFixture]
public class AssociatedDataTests {
  private sealed record Metadata(string Name, int Version);

  [Test]
  public void DefaultConstructor_InitializesAssociatedData() {
    var record = new AesGcmString<Metadata>();

    Assert.That(record.AssociatedData, Is.Empty);
  }

  [Test]
  public void Constructor_WithNullAssociatedData_Throws() {
    Assert.Throws<ArgumentNullException>(() => new AesGcmString<Metadata>(new byte[12], [], new byte[16], null!));
  }

  [Test]
  public void SetAndGetAssociatedData_UsesSerializerOptions() {
    var options = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    var expected = new Metadata("orders", 3);
    var record = new AesGcmString<Metadata>();

    record.SetAssociatedData(expected, options);
    var actual = record.GetAssociatedData(options);

    Assert.Multiple(() => {
      Assert.That(Encoding.UTF8.GetString(record.AssociatedData), Is.EqualTo("{\"name\":\"orders\",\"version\":3}"));
      Assert.That(actual, Is.EqualTo(expected));
    });
  }

  [Test]
  public void StringConversion_RoundTripsAllFields() {
    byte[] nonce = Enumerable.Range(1, 12).Select(value => (byte)value).ToArray();
    byte[] ciphertext = [13, 14, 15];
    byte[] tag = Enumerable.Range(16, 16).Select(value => (byte)value).ToArray();
    byte[] associatedData = Encoding.UTF8.GetBytes("metadata");
    var original = new AesGcmString<Metadata>(nonce, ciphertext, tag, associatedData);

    string encoded = original;
    AesGcmString<Metadata> parsed = encoded;

    Assert.Multiple(() => {
      Assert.That(encoded, Is.EqualTo($"{Convert.ToBase64String(nonce)}.{Convert.ToBase64String(ciphertext)}.{Convert.ToBase64String(tag)}.{Convert.ToBase64String(associatedData)}"));
      Assert.That(parsed.Nonce, Is.EqualTo(nonce));
      Assert.That(parsed.Ciphertext, Is.EqualTo(ciphertext));
      Assert.That(parsed.Tag, Is.EqualTo(tag));
      Assert.That(parsed.AssociatedData, Is.EqualTo(associatedData));
    });
  }

  [Test]
  public void StringConversion_WithNullInput_Throws() {
    Assert.Throws<ArgumentNullException>(() => { AesGcmString<Metadata> _ = (string)null!; });
  }

  [TestCase("")]
  [TestCase("one.two.three")]
  [TestCase("one.two.three.four.five")]
  public void StringConversion_WithWrongPartCount_Throws(string value) {
    Assert.Throws<FormatException>(() => { AesGcmString<Metadata> _ = value; });
  }

  [Test]
  public void StringConversion_WithInvalidBase64_Throws() {
    Assert.Throws<FormatException>(() => { AesGcmString<Metadata> _ = "AA==.AA==.AA==.!"; });
  }
}
