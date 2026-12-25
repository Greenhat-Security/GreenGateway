# Support

GreenGateway is an open source project. There is no paid support and no promised response time.

| You want to | Go to |
| --- | --- |
| Learn how something works | The [documentation](docs/README.md) |
| Fix a sign-in problem | [Your first sign-in token](docs/first-token.md) or [locked out?](docs/deployment/recovery-and-lockout.md) |
| Move to another version, or go back | [Upgrade and roll back](docs/upgrade.md) |
| Report a bug or ask for a feature | [Open an issue](https://github.com/Greenhat-Security/GreenGateway/issues/new/choose) |
| Report a security problem | [Report it privately](https://github.com/Greenhat-Security/GreenGateway/security/advisories/new). Do not open an issue. See the [security policy](SECURITY.md) |

## Which versions get fixes

GreenGateway 2.0 is a release candidate. Fixes go to `main` and into the next release candidate. Nothing is fixed in older versions, so please check a problem against the newest one first.

## What to put in a bug report

- The version, from **Status** in the admin UI.
- What you did, what you expected and what happened.
- The `X-Request-Id` of one affected response, and the event it leads to in **Logs**.

Remove tokens, keys, personal data and internal addresses before you post. Issues are public.
