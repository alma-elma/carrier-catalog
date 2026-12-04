# Signing

Carrier accepts `catalog.json` only with a valid Ed25519 signature.
The signature is `catalog.json.sig`: the raw 64 bytes, no encoding.
Carrier has the public key built in.

## How a catalog is published

1. A pull request changes `catalog.json`. The `verify` workflow checks it and downloads every file.
2. After the merge, the `sign and publish` workflow starts on `main`.
3. Its `sign` job uses the `catalog-signing` environment. A reviewer must approve the job.
4. The job checks `catalog.json` and refuses a `sequence` lower than the published one.
5. The job signs `catalog.json` with `scripts/sign`. The script checks the new signature with `keys/catalog-signing.pub.pem`.
6. The `deploy` job publishes `catalog.json` and `catalog.json.sig` to GitHub Pages in one deployment.

### Why GitHub Pages, not a signature commit

- The two files come from the same commit and go live together. Thus the published signature always matches the published catalog.
- If a job committed the signature to `main`, `main` would hold a new catalog with an old signature until that commit. That job would also need to push to a protected branch.
- No workflow needs write access to the repository contents to publish.

`catalog.json.sig` is not committed to the repository. The published copy is the only one.

## Set up the key pair

Do these steps once, on your own computer. Use OpenSSL 3 or later.
On macOS, the system `openssl` is LibreSSL and cannot sign with `-rawin`. Use Homebrew's `openssl@3`.

1. Make the private key:

   ```sh
   openssl genpkey -algorithm ed25519 -out catalog-signing.pem
   ```

2. Make the public key:

   ```sh
   openssl pkey -in catalog-signing.pem -pubout -out catalog-signing.pub.pem
   ```

3. Save `catalog-signing.pem` in your password manager, as a secure note or a file attachment.
4. Optional: make a second key pair the same way and keep it offline. Build both public keys into Carrier. Then you can change keys without an app update.

### Add the private key to GitHub

1. In the repository, open **Settings → Environments** and create an environment named `catalog-signing`.
2. Under **Deployment protection rules**, turn on **Required reviewers** and add yourself.
3. Under **Deployment branches and tags**, select **Selected branches and tags** and add `main`.
4. Add an environment secret named `CATALOG_SIGNING_KEY`. Its value is the full text of `catalog-signing.pem`, with the `BEGIN` and `END` lines. With the GitHub CLI:

   ```sh
   gh secret set CATALOG_SIGNING_KEY --env catalog-signing --repo alma-elma/carrier-catalog < catalog-signing.pem
   ```

5. Delete `catalog-signing.pem` from your computer. The password manager keeps the only other copy.

Do not add the key as a repository secret. A repository secret is open to every workflow, with no approval.

### Add the public key to the repository

1. Copy `catalog-signing.pub.pem` to `keys/catalog-signing.pub.pem`.
2. Open a pull request with this file and merge it.

The `sign` job fails until this file exists.

### Give the public key to Carrier

Carrier needs the raw 32-byte public key. Print it as Base64:

```sh
openssl pkey -pubin -in catalog-signing.pub.pem -outform DER | tail -c 32 | base64
```

In Swift, `Curve25519.Signing.PublicKey(rawRepresentation:)` reads these 32 bytes.
Call `isValidSignature(_:for:)` with the bytes of `catalog.json.sig` and the exact bytes of `catalog.json`.
Do not parse or reformat `catalog.json` before the check.

## Set up GitHub Pages

1. Open **Settings → Pages**.
2. Under **Build and deployment**, set **Source** to **GitHub Actions**.

The files are then at:

- `https://alma-elma.github.io/carrier-catalog/catalog.json`
- `https://alma-elma.github.io/carrier-catalog/catalog.json.sig`

## Check a signature by hand

```sh
scripts/check-signature keys/catalog-signing.pub.pem catalog.json catalog.json.sig
```

## Tests

`tests/test-signing.sh` makes a throwaway key pair in a temporary folder, signs a test file and deletes the keys.
These test keys are never the production key and are never committed.

## If the private key leaks

1. Delete the `CATALOG_SIGNING_KEY` secret.
2. Make a new key pair as above.
3. Release a Carrier update that trusts only the new public key, or the second key from step 4 of the key set-up.
4. Replace `keys/catalog-signing.pub.pem` and sign the catalog again.
