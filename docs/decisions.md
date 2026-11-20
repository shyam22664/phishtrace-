# Design decisions

Decisions made while building PhishTrace, recorded as required by the build
brief. Where the brief left a choice open, the simplest defensible option was
taken and is documented here.

## Core analysis entry point

`analyze_email(raw, source_name, config, enrich=False)` lives in
`src/phishtrace/analyzer.py`. The build brief lists a repository tree without an
`analyzer.py`, but it also requires a single reusable entry point that a future
Gmail source can call. A small orchestration module keeps `cli.py` free of
analysis logic and avoids circular imports.

## Offline TLD extraction

`tldextract` is created with `suffix_list_urls=()`, so it never performs network
requests. A bundled snapshot is used. Unknown suffixes such as `.example`,
`.test` and `.invalid` produce an empty suffix, so `domains.registered_domain`
falls back to the last two labels. IP literals are returned unchanged.

## Documentation ranges

Python's `ipaddress` marks RFC 5737 documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`) as private because they are not globally
routable. The sample data is required to use those ranges, and the report is
required to show a likely origin IP. `domains.is_private_or_special` therefore
treats documentation ranges as usable for the origin heuristic while still
labelling them as fake in the docs.

## Config fallback

`load_config` searches, in order: an explicit `--config` path, the
`PHISHTRACE_CONFIG` environment variable, the repository `config/` directory,
and `./config`. If nothing is found the package uses embedded defaults that
mirror the YAML files. This keeps `pip install` usable without the repository.

## One finding per rule

A rule fires at most once per email. Multiple attachments or URLs that trigger
the same rule are aggregated into one finding whose detail lists the filenames
or the first offending URL. This keeps the score bounded, keeps the console
report readable, and makes every point traceable to one line.

## Mitigation cap

All mitigating findings are visible, but only `-2` points are subtracted. This
is enforced in `scoring.evaluate_signals` when the raw score is computed.

## Archive handling

ZIP members are listed with `zipfile`, never extracted. RAR and 7z are detected
by magic bytes and reported as uninspectable rather than adding a fragile
dependency. Encrypted ZIPs are detected from `ZipInfo.flag_bits & 0x1`.

## File type detection

A local signature table is authoritative; `python-magic` is optional and only
consulted when the local table returns `unknown`. This keeps behaviour
deterministic across CI runners.

## Markdown/HTML injection

Email-derived strings are escaped before being written to Markdown reports.
Pipes, backticks, angle brackets and newlines are neutralised so a malicious
email cannot forge report structure.

## Sample generation

All samples are generated deterministically by `samples/generate_samples.py`
using reserved domains and documentation IPs. Attachments are harmless dummy
bytes. The encrypted ZIP uses `pyzipper` (dev dependency) with password
`1234`; the file inside is a harmless text file.

## Gmail source

`intake/gmail_source.py` is a documented stub that raises
`NotImplementedError`. It deliberately imports no Google libraries so the
default install stays small and network-free.
