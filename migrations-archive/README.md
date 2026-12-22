# Archived migrations (0001–0024)

These migrations built the schema incrementally and are kept for historical
reference only. They are **not** applied by Wrangler: `migrations_dir` points at
`../migrations`, which now contains a single baseline.

`migrations/0001_live_baseline.sql` supersedes this chain. It was reconstructed
from the production D1 database (`nejat-bede`, `82e98eeb-2e2f-4fc8-87ff-0cea7664e5dc`)
via `sqlite_master` and reproduces the live schema as it stood after migrations
0001–0036 had been applied.

Do not re-add these files to `migrations/`; the sequence there must start at
`0001_live_baseline.sql`.
