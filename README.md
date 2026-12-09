# Evidence Custody Vault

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
