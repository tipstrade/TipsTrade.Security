# Contributing to TipsTrade.Security

## Prerequisites

- .NET 8 SDK
- Git
- An editor or IDE with C# and NUnit support

## Repository layout

```text
TipsTrade.Security.slnx
├── TipsTrade.Security/
│   └── Cryptography/      # Library source
├── Tests/
│   └── Cryptography/      # NUnit test source
├── docs/API.md            # Public API reference
└── README.md              # Overview and usage guide
```

## Set up the repository

From the repository root:

```powershell
dotnet restore .\TipsTrade.Security.slnx
dotnet build .\TipsTrade.Security.slnx --no-restore
dotnet test .\TipsTrade.Security.slnx --no-build
```

A clean build and passing test run establish the baseline before making changes.

## Development workflow

1. Create a focused branch for the change.
2. Make the smallest change that fully addresses the issue.
3. Add or update tests for behavior changes and edge cases.
4. Update `README.md` and `docs/API.md` when public behavior or APIs change.
5. Build the solution and run all tests.
6. Review the security checklist below before submitting the change.

## Coding conventions

Follow the conventions already used in the touched file:

- Enable and respect nullable reference types.
- Prefer implicit usings where the project provides them.
- Use two spaces for indentation in existing C# files.
- Place opening braces on the same line as declarations and control statements.
- Use descriptive test names in the `Member_Scenario_ExpectedResult` style.
- Keep public XML documentation accurate for all public members.
- Avoid adding dependencies when the .NET base class libraries provide the required behavior.

## Testing

The test project uses NUnit. Run the full suite with:

```powershell
dotnet test .\TipsTrade.Security.slnx
```

Run a focused test class with a fully qualified name filter, for example:

```powershell
dotnet test .\Tests\Tests.csproj --filter "FullyQualifiedName~Tests.Cryptography.EncryptionTests"
```

Changes to encryption behavior should cover, as applicable:

- 16-, 24-, and 32-byte keys.
- Byte array, UTF-8 string, and JSON round trips.
- Fresh nonces and valid tag sizes.
- Ciphertext, tag, and associated-data tampering.
- Invalid and null inputs.
- Maximum ciphertext limits.
- String serialization and parsing.

Never weaken a security assertion merely to make a test pass.

## Documentation changes

Keep documentation synchronized with source behavior:

- `README.md` is the user-facing overview, setup guide, and usage reference.
- `docs/API.md` documents every public type and extension method.
- `CONTRIBUTING.md` describes repository development practices.
- Public C# APIs should also have XML documentation comments.

Examples should use securely generated keys and must not imply that Base64 encoding provides confidentiality.

## Security review checklist

Cryptographic changes require particular care. Verify that the change:

- Uses `System.Security.Cryptography` primitives rather than implementing cryptography manually.
- Preserves AES-GCM authentication for ciphertext and associated data.
- Never reuses a nonce with the same key.
- Accepts only valid AES key sizes.
- Does not expose plaintext before tag verification succeeds.
- Does not log keys, plaintext, or other secrets.
- Applies bounded allocations when processing attacker-controlled input.
- Includes tampering and invalid-input tests.

If a proposed change affects the serialized format, key handling, nonce generation, authentication, or compatibility, document the migration and compatibility impact explicitly.

## Pull request expectations

A pull request should include:

- A concise explanation of the problem and solution.
- Tests demonstrating the intended behavior.
- Documentation updates for user-visible changes.
- A successful .NET 8 build and test run.
- Any compatibility or security considerations.

Keep unrelated formatting and refactoring out of focused changes so security-sensitive reviews remain clear.

## Licensing

The repository does not currently include a license file. Confirm licensing and contribution terms with the repository owner before submitting external contributions.
