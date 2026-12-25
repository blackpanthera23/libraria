# libraria

Read-only audit for an existing Markdown reference library used by AI agents.

`libraria` looks at a folder of Markdown notes and reports what would make it
easier for an agent to use, before anything is changed:

- **Folder sprawl**: folders whose notes share vocabulary or a name word
  (`teardowns`, `ig-teardowns`, `social-teardowns`), with a suggested type.
  A folder that is already a taxonomy type, with notes of that type, keeps its
  type and is not proposed for a merge.
- **Frontmatter coverage**: which notes have complete, partial or missing
  frontmatter, per field.
- **Duplicates**: the same URL written in different ways (`http`/`https`,
  `www.`, tracking parameters, YouTube short links), and files with identical
  content.
- **Broken relative links** and **stale hand-written indexes**.
- **Secret findings and hidden instructions** (prompt-injection-looking text):
  only path, line and kind are shown; the value is never printed.
- **Raw dump candidates, tool configs and MCP server names** (never config
  values).
- **A draft profile**: proposed folder mappings, raw dumps and taxonomy as
  YAML you can review. It is never applied.

`libraria audit` is v0.1: it **never writes inside the folder it audits**, makes
no network requests and calls no model.

## Install

```sh
git clone https://github.com/blackpanthera23/libraria.git
cd libraria
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/libraria --help
```

or with pipx:

```sh
pipx install .
```

(The distribution name is `libraria-audit`; the `libraria` name on PyPI is
already taken by an unrelated package.)

## Use

```sh
libraria audit .                    # Markdown report to stdout
libraria audit ~/notes --json       # one JSON object to stdout
libraria audit ~/notes --out report.json
libraria audit ~/notes --out report.md
```

The path defaults to the current directory. `--out` is refused when it points
inside the audited folder, inside common tool/config folders (`.hermes`,
`.claude`, `.codex`, `.kiro`, `Library/LaunchAgents`) or inside a git
repository. An existing `--out` file is never replaced unless `--overwrite` is
passed.

Exit codes: `0` report produced; `2` could not run (bad path, refused output).

## Customizing for your library

No configuration is required. If `<library>/_system/schema.yaml`,
`taxonomy.yaml` or `migration-rules.yaml` exist, `libraria` reads them as the
defaults instead of the built-in seed. The built-in schema and taxonomy are
examples; copy them from `src/libraria/seed/_system/` into your library's
`_system/` folder to edit them.

To stop reporting known-safe public contacts as secret findings, add
`<library>/_system/secret-allowlist.yaml`:

```yaml
version: 1
entries:
  - kind: phone
    value: "+60 3-1234 5678"
    reason: "public office line on the company website"
```

The value is matched by kind and normalized form (phone numbers by digits,
leading `60` treated as `0`). The allowlist is never repeated in the report.

## What it does not do

Version 0.1 is audit only. It does not move files, rewrite links or fix
frontmatter. Cleanup with apply and rollback is planned for a later version.
`libraria` is not a note-taking app and does not replace Obsidian, Logseq or
any other editor.

## Development

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

## License

MIT. See [LICENSE](LICENSE).
