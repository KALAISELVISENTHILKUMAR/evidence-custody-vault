# Browser workbench

Open index.html on a secure local origin or serve the static artifact from an
authorized HTTPS host. No wallet, backend, third-party scripts or file upload.
The CSP denies outbound network connections; the manifest resides only in tab
memory until downloaded. File hashes are not backups, and files are never saved
by this UI. Reload clears state. Never ingest private evidence into an origin
you do not trust; verify the source before use.

Choose an authorized local sample, assign opaque case/evidence/custodian IDs,
hash it, and optionally transfer custody. Download a manifest and checkpoint;
retain the checkpoint independently. Import a manifest with that checkpoint to
verify hash-chain integrity, and reselect evidence bytes to verify file hashes.
Fresh hashes do not authenticate people; this local format is separate from the
CLI manifest and no signed storage, user accounts or production legal custody
is claimed.

To regenerate the self-contained artifact: python build.py. Test the engine and
content security policy integrity: node --test browser.test.js.
