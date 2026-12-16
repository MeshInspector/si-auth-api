# si-auth-api

AWS Lambda functions for SmileInspector authentication: `auth_proxy`, `domain_key` and `token_check` in `src/`.

`token_check` verifies tokens with the key from `TOKEN_SECRET_KEY`, or, where there are no environment variables
(Lambda@Edge), from `src/token_check/secret-key.txt`, written into the package at deploy time.

Tests: `npm ci && npm test`.

# License

The source code in this repository is licensed under the GNU General Public License v3.0 only (`GPL-3.0-only`). The full text is in [LICENSE](LICENSE).
