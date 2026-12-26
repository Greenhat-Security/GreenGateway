# Calling an API as each user

Normally a Connection has one credential, and the API sees every call as the gateway. This page covers the three ways to tell the API which person is calling. All need HTTPS.

| Use | When |
| --- | --- |
| [Signed caller assertions](caller-assertions.md) | You control the API and can verify a signed token that names the caller |
| [Delegated issuer tokens](delegated-tokens.md) | The API's own sign-in service can exchange a caller's identity for a token of theirs |
| [Google domain-wide delegation](google-delegation.md) | The API is Google Workspace |

If one credential for everyone is enough, read [one credential per API](one-credential-per-api.md) instead. Setup, secrets and day-to-day operation are in the [operator guide](operator-guide.md), and what each side trusts is in the [trust boundary](per-caller-trust-boundary.md).
