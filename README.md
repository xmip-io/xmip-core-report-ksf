# xmip-core-report-ksf

KSF, as the Regulation Quest probes it (ADR-0072, amendment 2026-12-09).
Försvarsmakten's *Krav på IT-säkerhetsförmågor hos IT-system*, version 3.1,
the latest found on 2026-12-09, read with FFS 2025:3: its 23 requirements,
each named in English and cited by its identifier and the section of FFS
2025:3 that asks the same.

| Item | What it is |
| --- | --- |
| `Ksf` | The `report::Regulation`, offered on every surface as `KSF`, its requirements in order |
| `tests.rs` | Every state of every probe, and every word the regulation says held to ADR-0072 clause 8 (`report::fixture::held_to_its_words`) |

Each requirement, its citation and what its probe finds is tabled once, in
ADR-0072's amendment of 2026-12-09; the text read, and when, is in
`src/lib.rs`. A finding is evidence, a gap or not applicable, never a
verdict: whether an installation meets the regulation is its owner's legal
judgment.

`xmip-core-operate` composes it among the regulations every surface offers,
the Regulation Report's choices (`reports::regulations()`); nothing else
names it.

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
