# EncJson architecture

The workspace contains the `encjson` CLI and `encjson-core`. KBA uses the CLI to read and render encrypted deployment inputs. Git stores the encrypted document and its recipient identifier. The private key is supplied separately.

The CLI supports the existing legacy documents and version 3 recipient bundles. It can edit, rotate, encrypt, decrypt and export values locally. Local keys can be copied with `sync-dir`.

For centralized runtime configuration, a publishing job can decrypt the source document and send its environment values to SRC. The application reads its environment through SCS. The application and SCS do not require the EncJson private key in that flow.
