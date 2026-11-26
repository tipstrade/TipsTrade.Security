# API reference

Namespace: `TipsTrade.Security.Cryptography`

All public APIs target .NET 8. Encryption and decryption are implemented as extension methods over `IAesGcmRecord`.

## `AesGcmString`

A mutable AES-GCM record with a compact string representation. It implements `IAesGcmRecord` and `IMaxCiphertextSize`.

### Constructors

| Signature | Description |
| --- | --- |
| `AesGcmString()` | Creates a record with an empty ciphertext, a 12-byte nonce, a 16-byte tag, and `MaxCiphertextSize` set to `int.MaxValue`. |
| `AesGcmString(byte[] nonce, byte[] ciphertext, byte[] tag)` | Creates a record backed by the supplied arrays. Throws `ArgumentNullException` for a null argument. Array sizes are validated when encrypting or decrypting. |

### Properties

| Property | Type | Description |
| --- | --- | --- |
| `Ciphertext` | `byte[]` | Encrypted bytes. Encryption replaces this array with one matching the plaintext length. |
| `Nonce` | `byte[]` | AES-GCM nonce. Encryption fills the existing array with secure random bytes. The default length is 12 bytes. |
| `Tag` | `byte[]` | Authentication tag buffer. The default length is 16 bytes. |
| `MaxCiphertextSize` | `int` | Maximum plaintext size accepted during encryption and ciphertext size accepted during decryption. Defaults to `int.MaxValue`. |

### Conversion and formatting

- `ToString()` returns `Base64(Nonce).Base64(Ciphertext).Base64(Tag)`.
- The implicit conversion to `string` calls `ToString()`.
- The implicit conversion from `string` requires exactly three dot-separated Base64 components.
- Parsing can throw `ArgumentNullException` or `FormatException`.

The conversion only parses data; it does not authenticate it. Decrypt the parsed record before trusting any values derived from it.

## `AesGcmString<T>`

Extends `AesGcmString` with typed associated data and implements `IAssociatedData<T>`.

### Constructors

| Signature | Description |
| --- | --- |
| `AesGcmString()` | Creates a record with empty associated data and the base record defaults. |
| `AesGcmString(byte[] nonce, byte[] ciphertext, byte[] tag, byte[] associatedData)` | Creates a record backed by the supplied arrays. Throws `ArgumentNullException` for a null argument. |

### Additional property

| Property | Type | Description |
| --- | --- | --- |
| `AssociatedData` | `byte[]` | Data included in AES-GCM authentication but not encrypted. |

### Associated-data methods

#### `void SetAssociatedData(T value, JsonSerializerOptions? options = null)`

Serializes `value` to JSON, encodes it as UTF-8, and assigns the resulting bytes to `AssociatedData`. Call this before encryption so the data is included in the authentication tag.

#### `T? GetAssociatedData(JsonSerializerOptions? options = null)`

Decodes `AssociatedData` as UTF-8 and deserializes it from JSON. Do not trust the result until the record has been successfully decrypted.

### Conversion and formatting

The generic record uses four Base64 components:

```text
Nonce.Ciphertext.Tag.AssociatedData
```

The implicit conversion from `string` requires exactly four components.

## `IAesGcmRecord`

Contract required by all records that use the encryption extension methods.

```csharp
public interface IAesGcmRecord {
  byte[] Ciphertext { get; set; }
  byte[] Nonce { get; set; }
  byte[] Tag { get; set; }
}
```

The built-in validation requires:

- A 16-, 24-, or 32-byte key.
- Non-null `Ciphertext`, `Nonce`, and `Tag` arrays.
- A nonce and tag length accepted by .NET's `AesGcm` implementation.
- Non-null `AssociatedData` when the record also implements `IAssociatedData`.

## `IAssociatedData`

Adds a mutable `byte[] AssociatedData` property to a record. The encryption and decryption methods pass this value to AES-GCM as authenticated associated data.

## `IAssociatedData<T>`

Extends `IAssociatedData` with JSON helpers:

- `T? GetAssociatedData(JsonSerializerOptions? options = null)`
- `void SetAssociatedData(T value, JsonSerializerOptions? options = null)`

Custom implementations control how typed metadata is serialized.

## `IMaxCiphertextSize`

Adds an `int MaxCiphertextSize` property. The extension methods enforce it as follows:

- `Encrypt` rejects plaintext whose byte length exceeds the limit.
- `Decrypt` rejects ciphertext whose byte length exceeds the limit.

The check is applied only to records implementing this interface.

## `ExtensionMethods`

### Encryption

#### `T Encrypt<T>(this T record, byte[] plaintext, byte[] key) where T : IAesGcmRecord`

Validates the record and key, enforces the optional size limit, fills the nonce with secure random bytes, allocates the ciphertext, and performs AES-GCM encryption. Returns the same record instance.

#### `T Encrypt<T>(this T record, string value, byte[] key) where T : IAesGcmRecord`

Encodes the string as UTF-8 and delegates to byte-array encryption.

#### `T Encrypt<T, TValue>(this T record, TValue value, byte[] key, JsonSerializerOptions? options = null) where T : IAesGcmRecord`

Serializes the value to JSON and delegates to string encryption.

Encryption can throw:

- `ArgumentNullException` for a null plaintext, string, or key.
- `CryptographicException` for an invalid key, record buffer, nonce or tag size, associated data, or size-limit violation.

### Decryption

#### `byte[] Decrypt(this IAesGcmRecord record, byte[] key)`

Validates inputs, enforces the optional size limit, authenticates the record and associated data, and returns plaintext bytes.

#### `string DecryptAsString(this IAesGcmRecord record, byte[] key)`

Decrypts and decodes the plaintext as UTF-8.

#### `T Decrypt<T>(this IAesGcmRecord record, byte[] key, JsonSerializerOptions? options = null)`

Decrypts UTF-8 JSON and deserializes it as `T`. Throws `InvalidOperationException` if deserialization returns `null`.

Decryption can throw:

- `ArgumentNullException` for a null key.
- `CryptographicException` for invalid inputs or a size-limit violation.
- `AuthenticationTagMismatchException` when ciphertext, tag, associated data, or the key does not authenticate.
- `JsonException` when JSON cannot be deserialized as requested.
- `InvalidOperationException` when JSON deserialization produces `null`.

## Operational notes

- `AesGcmString` instances are mutable and are not designed for concurrent mutation.
- Calls to `Encrypt` mutate and return the same record.
- The key is never stored by the library.
- Serialized record components are encoded, not encrypted as a container. Ciphertext is protected by AES-GCM; nonce, tag, and associated data remain visible.
