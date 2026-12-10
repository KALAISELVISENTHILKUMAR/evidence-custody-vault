# Evidence Custody Vault

[Open the live browser tool](https://kalaiselvisenthilkumar.github.io/evidence-custody-vault/browser/). Hashes selected files and checks custody records in the browser without uploading the files. It operates while open and is not an always-on service.

Offline local exercise for case manifests, content addressing, custody changes,
and verification against a separately kept checkpoint. Python 3.11+; no dependencies.

## Demo

Use an empty working folder for the generated vault and checkpoint.

```sh
python vault.py demo-vault init
python vault.py demo-vault ingest case-1 note-1 analyst-a . evidence.fixture
python vault.py demo-vault checkpoint trusted-checkpoint.json
python vault.py demo-vault transfer case-1 note-1 analyst-a analyst-b
python vault.py demo-vault history case-1
python vault.py demo-vault verify --checkpoint trusted-checkpoint.json
python -m unittest -v
```

The checkpoint binds a verified prefix of the journal; newer custody events are
allowed. Save it in a separate trusted location before validating the vault.
Records commit to sequence, previous digest and canonical event data. Custody
is reconstructed on read. Verification rehashes stored blobs and checks the
checkpoint. The same blob may belong to multiple distinct case/evidence IDs.
Already-held evidence IDs, escaping paths, symlinks, and invalid transfers fail
closed with exit code 2. The exclusive lock prevents normal concurrent writers.

## Limits

Append-only behavior is enforced by this CLI, not OS immutability. The checkpoint
is **unsigned**: an actor who controls both journal and checkpoint can replace
both. Actor IDs are documentary, not authenticated. Local trusted single-host
fixture environment only; concurrent filesystem modification by another
process, stale lock recovery, large-file ingest limits, and crash-consistent
blob garbage collection are out of scope. A failed write can leave an orphan
blob; verification checks referenced blobs, not the orphan inventory.

AI-assisted portfolio starter tested on synthetic evidence. Not production
forensics or a legal chain-of-custody system.

## Optional local inbox watcher

On Linux/macOS, make a dedicated, non-symlink inbox outside the vault:

```sh
mkdir demo-inbox
python watch_inbox.py demo-vault demo-inbox --case case-1 --actor analyst-a
```

Keep that process running, then in another terminal under the repo:

```sh
printf 'new synthetic review note\n' > demo-inbox/note.txt
python vault.py demo-vault history case-1
python vault.py demo-vault verify --checkpoint trusted-checkpoint.json
```

Wait for the watcher to print an `ingested` JSON record before querying history.
It also processes existing eligible files after two stable scans. Use Ctrl+C
to stop it. For a quick finite run use `--poll 0.25 --stop-after-polls 8`.
The watcher is opt-in, local-only, and does not install a service or run at
startup. It never moves, edits or deletes inbox files and never uses a network.

A file must be a direct regular child with a portable filename and stable
metadata on two scans, before/after reading, and at re-stat. Name and content
determine a custody ID; changing content under the same name creates a revision
and replaying a previously seen name/content pair is idempotent across restarts.
The watcher emits structured reasons and skips symbolic and hard links, nested items, and
oversized files (4 MiB default). Prefer atomic producer rename from outside the
inbox for guaranteed completeness; the two-scan heuristic is not a protocol for
slow in-place writers. Use a dedicated small folder controlled by a single
trusted local operator. It is not hardened against a malicious concurrent
filesystem writer; no mounted or real production evidence is required.
