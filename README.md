# The Hunt

Personal bug bounty / vulnerability disclosure research workspace.

## Layout

```
the-hunt/
├── README.md
└── recon/          # recon tooling, notes, and local run outputs (outputs ignored by git)
```

## Recon

`recon/` holds the reusable reconnaissance toolkit and target outputs.
See [`recon/README.md`](recon/README.md) for usage, safety rails, and output layout.

Current focus: NASA Vulnerability Disclosure Program (Bugcrowd) — `globe.gov`, `nasa.gov`, `usgeo.gov`.

> Only test assets that are explicitly in scope for the relevant program. Validate every
> finding manually; automated scan output alone is not a report.
