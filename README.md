# TipsTrade.Security

`TipsTrade.Security` is a .NET 8 library for encrypting byte arrays, UTF-8 strings, and JSON-serializable values with AES-GCM. It provides mutable record types that can be stored as compact, dot-delimited strings and supports authenticated associated data (AAD).

## Features

- AES-GCM authenticated encryption using 128-, 192-, or 256-bit keys.
- Byte array, string, and JSON serialization helpers.
- Portable `Nonce.Ciphertext.Tag` string representation.
- Optional typed associated data with a `Nonce.Ciphertext.Tag.AssociatedData` representation.
- Configurable plaintext and ciphertext size limits.
- Extensible interfaces for custom encrypted record types.

## Requirements

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

## Get started

The repository does not currently define NuGet package metadata. Reference the project directly from another project in the same checkout:

```powershell
dotnet add <your-project.csproj> reference .\TipsTrade.Security\TipsTrade.Security.csproj
```

Import the namespace:

```csharp
using TipsTrade.Security.Cryptography;
```

## Usage

### Encrypt and decrypt a string

```csharp
using System.Security.Cryptography;
using TipsTrade.Security.Cryptography;

byte[] key = RandomNumberGenerator.GetBytes(32);
var record = new AesGcmString();

record.Encrypt("Confidential data", key);
string plaintext = record.DecryptAsString(key);
```

`Encrypt` fills the record's nonce with cryptographically secure random bytes and replaces its ciphertext. The default record uses a 12-byte nonce and a 16-byte authentication tag.

### Store and restore an encrypted record

```csharp
string storedValue = record;
AesGcmString restored = storedValue;

string plaintext = restored.DecryptAsString(key);
```

The stored form contains Base64-encoded components separated by periods:

```text
Nonce.Ciphertext.Tag
```

### Encrypt and decrypt JSON

```csharp
using System.Security.Cryptography;
using System.Text.Json;
using TipsTrade.Security.Cryptography;

var options = new JsonSerializerOptions {
  PropertyNamingPolicy = JsonNamingPolicy.CamelCase
};
byte[] key = RandomNumberGenerator.GetBytes(32);
var source = new Order(42, "Pending");

var record = new AesGcmString().Encrypt(source, key, options);
Order result = record.Decrypt<Order>(key, options);

public sealed record Order(int Id, string Status);
```

Use compatible `JsonSerializerOptions` when encrypting and decrypting.

### Authenticate associated data

Associated data is authenticated but not encrypted. It is useful for metadata that must remain readable while tampering must cause decryption to fail.

```csharp
using System.Security.Cryptography;
using TipsTrade.Security.Cryptography;

byte[] key = RandomNumberGenerator.GetBytes(32);
var record = new AesGcmString<Metadata>();

record.SetAssociatedData(new Metadata("tenant-7"));
record.Encrypt("secret", key);

string storedValue = record;
AesGcmString<Metadata> restored = storedValue;

string plaintext = restored.DecryptAsString(key);
Metadata? metadata = restored.GetAssociatedData();

public sealed record Metadata(string Tenant);
```

Set associated data before encryption. Do not trust deserialized associated data until `Decrypt`, `DecryptAsString`, or `Decrypt<T>` succeeds, because parsing the stored string does not authenticate it.

### Limit ciphertext size

`AesGcmString` implements `IMaxCiphertextSize`. Set the limit before encrypting or decrypting data from an untrusted source:

```csharp
var record = new AesGcmString {
  MaxCiphertextSize = 64 * 1024
};
```

Encryption rejects plaintext larger than the limit, and decryption rejects ciphertext larger than the limit.

### Implement a custom record

Any type implementing `IAesGcmRecord` can use the encryption extension methods:

```csharp
public sealed class EncryptedRecord : IAesGcmRecord {
  public byte[] Ciphertext { get; set; } = [];
  public byte[] Nonce { get; set; } = new byte[12];
  public byte[] Tag { get; set; } = new byte[16];
}
```

Implement `IAssociatedData` to supply AAD and `IMaxCiphertextSize` to enforce a size limit.

## Architecture

The solution contains two projects:

| Project | Purpose |
| --- | --- |
| `TipsTrade.Security` | .NET 8 class library containing cryptography record models, contracts, serialization, validation, and AES-GCM extension methods under `TipsTrade.Security.Cryptography`. |
| `Tests` | NUnit tests covering encryption, serialization, validation, tamper detection, and associated data. |

The library source is located in `TipsTrade.Security/Cryptography`, and its public types use the `TipsTrade.Security.Cryptography` namespace.

The main flow is:

1. A record supplies nonce, tag, and ciphertext buffers through `IAesGcmRecord`.
2. `ExtensionMethods.Encrypt` validates the record and key, generates a new nonce, and invokes `System.Security.Cryptography.AesGcm`.
3. `ExtensionMethods.Decrypt` validates inputs, verifies the authentication tag, and returns plaintext only when authentication succeeds.
4. `AesGcmString` converts the binary record components to and from a storage-friendly string.

See [API reference](docs/API.md) for the public surface and [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow.

## Security guidance

- Generate keys with a cryptographically secure random number generator and store them in a dedicated secret-management system.
- Use only 16-, 24-, or 32-byte AES keys. Never use passwords directly as keys; use an appropriate password-based key derivation function when passwords are unavoidable.
- Never reuse a nonce with the same key. The provided `Encrypt` methods generate a fresh nonce for each call.
- Treat the serialized record as untrusted until AES-GCM authentication succeeds.
- Associated data is visible in the serialized representation; do not put secrets in it.
- Set a practical `MaxCiphertextSize` before processing untrusted records to constrain memory allocation.
- Avoid exposing whether authentication failed because of ciphertext, tag, associated data, or key differences.

## Build and test

From the repository root:

```powershell
dotnet restore .\TipsTrade.Security.slnx
dotnet build .\TipsTrade.Security.slnx --no-restore
dotnet test .\TipsTrade.Security.slnx --no-build
```

## License

No license file is currently included. Add a license before distributing or accepting external contributions.
