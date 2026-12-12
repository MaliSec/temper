# GPOS SRG profile

Temper's images assessed against DISA's General Purpose Operating System
Security Requirements Guide (GPOS SRG). DISA publishes no STIG for container
images; this is Temper's own profile, built from the SRG, as other image
vendors do. It is a self-assessment, not a DISA-published STIG.

- `srg-source`: the SRG release the profile follows (DISA's download URL and
  its SHA-256).
- `rules.yaml`: one decision per SRG requirement, with its reason and, where
  the image can show it, the check that verifies it.

A decision is one of:

| status | meaning |
|---|---|
| `check` | verified in every image by the named check |
| `not_applicable` | the function does not exist in the image (no logon, no remote access, no hardware); the named check keeps it that way |
| `pipeline` | met by Temper's build and release process (locked builds, nightly releases, signatures) |
| `deployer` | met outside the image: by the host (auditing, clocks, kernel memory protections), the orchestrator (resource limits, network policy), the application's configuration (TLS) or the organization (DoD PKI) |

The three FIPS cryptography requirements are met only by the `-fips` images.

## Checks

`checks/` holds one OVAL check per name in `rules.yaml`. `build.py` builds
the SCAP 1.3 datastream from the SRG, `rules.yaml` and the checks: every
requirement keeps DISA's text, severity and identifiers and carries Temper's
decision in its rationale. In the results, requirements with a check pass or
fail; `not_applicable` ones without a check are `notapplicable`; `pipeline`
and `deployer` ones are `notchecked`, with the reason.

## Running it

```sh
./scripts/check-stig.sh              # every dist/*.tar
./scripts/check-stig.sh node-fips    # one image
```

It builds the scanner image (`scanner/`, OpenSCAP and Python from Wolfi,
locked like the images), downloads the SRG and checks its SHA-256, builds
the datastream, and scans each tar. The scanner unpacks the image's layers
into a scratch directory, as a container runtime would, and evaluates the
profile there. It writes three records to `/.temper-scan/` in that copy, for
what OpenSCAP cannot read itself: the image's user, its environment, and the
files that hold a PEM private key (OpenSCAP's content probe errors on binary
files). An image that has `/.temper-scan` of its own is refused. Results and
an HTML report go to `dist/stig/<image>/<platform>.{xml,html}`. CI runs it on
every build.

Before scanning, `selftest.py` evaluates the `fips-provider` check against
the configuration temper-gofips ships (`providers/gofips/openssl-gofips.cnf`),
which must pass, and against broken variants of it (`openssl_conf` outside
the default section, gofips not activated, the default provider loaded, and
others), each of which must fail.

A failed requirement fails the check, except where the check does not apply
to the image's tier: `fips-provider` outside the `-fips` images,
`no-shell` in the shell tier and debug variants, and `no-package-manager`
in debug variants.
