# The Hunt

Personal bug bounty / vulnerability disclosure research workspace.

## Layout

```
the-hunt/
├── README.md
└── recon/          # reusable recon tooling and notes
```

## Recon

`recon/` holds the reusable reconnaissance toolkit.
See [`recon/README.md`](recon/README.md) for usage, safety rails, and output layout.

Target-specific run outputs are kept out of this public repo (they live in a private workspace).

Current focus: NASA Vulnerability Disclosure Program (Bugcrowd) — `globe.gov`, `nasa.gov`, `usgeo.gov`.

> Only test assets that are explicitly in scope for the relevant program. Validate every
> finding manually; automated scan output alone is not a report.
