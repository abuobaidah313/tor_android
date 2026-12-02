# tor_android

Android native Tor engine for the chat app. Releases contain the three ABI-specific libraries, named by SHA-256, and an Ed25519-signed `engine.json` manifest. No APK is built or published.

Every six hours the workflow compares the latest stable Arti GitLab tag with the latest official Tor release blog announcement. Both must name the same suite. The GitLab tag’s commit pins the Rust source and determines the `arti-client` version. A compiler/FFI failure on any ABI prevents publication.

The build jobs have read-only access and no signing secret. Only the publish job uses the repository Actions secret `ENGINE_SIGNING_KEY` (base64 of an Ed25519 PKCS#8 PEM). Its public key is in `engine-signing-public.txt` and pinned in the app. GitHub Actions uses its built-in token to upload to Releases; clients download without credentials.
