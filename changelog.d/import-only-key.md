### Fixed: `openctem import` names the key it needs

- `OPENCTEM_API_KEY` for `openctem import` is a service account key created as "Import only" in the console (platform release with import-only keys); the help and docs/tools/cli.md say so instead of listing permissions a read-only key could never use.
- A refusal caused by the key's kind names the fix: a read-only key ("API keys are read-only") points to an import-only key; an import-only key used for `targets export` ("This key can only send imports") points to a read key; a key limited to one format says so.
