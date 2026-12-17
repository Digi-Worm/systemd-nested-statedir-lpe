# Disclosure & CVE status (checked 2026-12-17)

## Timeline

| date | event |
|---|---|
| 2017-09-28 | `a1164ae380` — "core: chown() StateDirectory= and friends recursively when starting a service" introduces the recursive chown (`path_chown_recursive()`; opens `O_NOFOLLOW` at this point) |
| 2024 (v254) | `path_chown_recursive()` called with `AT_SYMLINK_FOLLOW` → the **final** component is followed too (1-level variant, v254–v256) |
| 2025 (v257) | `is_idmapping_supported()` adds a final-component `O_NOFOLLOW` check → only the **intermediate** symlink is followed (2-level variant) |
| 2026-12-02 | fix commit `ac927fce28` authored |
| 2026-12-11 | PR [systemd/systemd#45385](https://github.com/systemd/systemd/pull/45385) "core: pin nested service directories before changing ownership" opened by `bluca`; v263-rc3 tagged (does not contain the fix) |
| 2026-12-14 | commit `ac927fce28` committer date |
| 2026-12-15 | PR #45385 merged to `main` |
| 2026-12-17 | this write-up; NVD / GitHub advisories queried: no CVE / GHSA for this issue |

## Where the fix is (and is not)

* **main** — `ac927fce28` / PR #45385: fixed. Walks descendants from the outer directory fd
  without following symlinks; uses pinned fds for mode/ownership/id-mapping/quota. Adds
  `TEST-23-UNIT-FILE.statedir.sh` nested-symlink regression tests and a man-page rule.
* **v263-rc3** (2026-12-11) — vulnerable (60 commits before the fix).
* **v262.2** (latest stable) — vulnerable (`src/core/exec-invoke.c:3300`).
* **v262-stable** — identical `exec-invoke.c` to v262.2 (no backport yet).
* **v260-stable** — vulnerable (`AT_SYMLINK_FOLLOW` still present).
* **older releases** (≤ v253, v249, v252 …) — vulnerable to the **2-level** variant; the
  1-level variant only applies to v254–v256.

## CVE / advisory checks

* **NVD**, `keywordSearch=systemd`, published 2026-10-01..2026-12-17 → 13 entries; none
  describes this issue. `StateDirectory`, `ac927fce28`, `path_chown_recursive` → 0 results.
* **GitHub**, `systemd/systemd` security advisories (19 listed) → none for this issue.
* **PR #45385** labels: `documentation`, `pid1`, `util-lib`, `tests`, `claude-review` — no
  security label, no CVE reference; one automated review comment; no linked issue.
* **The "symlinks present in non-terminal path components … obtain ownership of arbitrary
  files" snippet is CVE-2018-6954** (`systemd-tmpfiles` through 237, published 2018-02-13) —
  a different component; same bug class.
* Related bug-class CVEs (not this code path): CVE-2018-6954, CVE-2017-18078,
  CVE-2025-27591, CVE-2026-3888, CVE-2022-29799/29800.

## Is this a 0-day?

**No.** The fix PR is public on `main` since 2026-12-15 and this write-up was produced after
the fix was merged (the bug was found from the fix diff). The bug class is old and known.
The narrow novelty is that no CVE/GHSA/write-up describes this specific
`setup_exec_directory()` nested-symlink path. Accurate label: **fixed-in-main-only,
unassigned-CVE, unpatched-in-releases local-root LPE** (n-day / release-level).

## If you want a CVE

Report with the systemd security process (`docs/SECURITY.md`):

* email **systemd-security@redhat.com**, or
* open a **private GitHub Security Advisory** at
  <https://github.com/systemd/systemd/security/advisories/new> (preferred by systemd; they
  coordinate with distributions and a CNA).

Include:

1. PR #45385 + commit `ac927fce28`;
2. affected-version matrix (2-level: all unfixed releases ≤ v262.2 and v263-rc3; 1-level:
   v254–v256, e.g. Ubuntu 24.04 `255.4`);
3. the two live PoCs (`poc/`), the exploit (`exploit/`) and the captured evidence logs;
4. preconditions and impact (unprivileged service user → root);
5. note that no CVE/GHSA was found on 2026-12-17 and ask whether one is reserved/planned.

Alternatives: MITRE CNA (<https://cveform.mitre.org/>), Red Hat CNA, Debian/Ubuntu security
teams for backports. Expect a moderate severity (local, config-dependent; rough CVSS
6.5–7.8) and possible classification as hardening, since upstream merged the change without
a security label. Do not describe it as a 0-day or claim an assigned CVE.

## Recommendation

Treat the issue as **public** (the fix PR is public). Focus on getting the fix backported to
v262-stable, v260-stable and distro packages (Ubuntu 24.04's systemd 255 is affected via the
1-level variant), and on identifying units that match the pattern (see
`exploit/check_nested_units.sh`).
