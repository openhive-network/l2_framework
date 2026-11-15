# l2_framework under AIDEV

AIDEV verifies changes to this repository through the slots in `project.yaml`,
integrates them into `aidev/integration`, and hands that off to `master` through a
merge request: `aidev handoff l2-framework --session <name>` opens or updates the merge
request and starts the GitLab pipeline on `aidev/integration`. Merge it **keeping the
source branch**: this project deletes source branches on merge by default, and
`aidev/integration` must survive (it is protected for that reason).

GitLab CI doesn't run for AIDEV branches (`ai/*`, `session/*`, pushes to
`aidev/integration`); see `.gitlab-ci.yml` `workflow:`. It still gates the merge into
`master`.

## Branches

- `aidev/integration` — the integration branch. Automated work lands here and nowhere else.
- `ai/*` — one branch per task, created and deleted by the platform. Do not commit to them.
- `session/*` — a session's accumulated work, landed on the integration branch as a batch.

## Suites

`.aidev/run-checks.sh <suite> <step>...` runs the named steps and writes junit under
`test-results/<suite>/` (`junit.xml`, one case per step, plus the pytest reports);
the exit code is the verdict.

| Step | What |
|---|---|
| `static` | `shellcheck` on every `*.sh` (CI's `lint_bash_scripts`, but failing on findings); `sqlfluff lint` over `db/` and `tests/`, report-only as CI's `lint_sql_scripts` is (a skipped case names the count, `sql-lint.json` has the findings) |
| `install` | `scripts/install_app.sh` into the image's HAF database, then once more: a reinstall (what a haf_api_node `up` does) must find the context and skip |
| `unit` | `tests/authority/authority_test.sql`, `early_block_processing_test.sql` and `tests/app_driver/register_app_test.sql` through psql (the verifier's unit tests, the keep-monotonic early block processing check and `l2.register_app`'s dependency resolution, need `install`) `tests/jcs/test_jcs_digest.py` through pytest in the harness env → `unit-jcs.xml`, and `tests/scripts/process_blocks_stop_test.sh` (`scripts/process_blocks.sh` stops within 10 s with exit 0 on SIGTERM and leaves no `l2_framework_processing` session, also with `LOG_FILE` set, when its output is appended to that file as well; a psql failure still exits non-zero) |
| `e2e` | `tests/integration/test_l2_notes.py`, `test_authority_tracking.py`, `test_verify_authority_oracle.py`, `test_register_app_custom_json_id.py`, `test_l2_apply_signer_keys.py` under HAF's test-tools harness, as `scripts/run_e2e_test.sh` runs them in CI (each test spins its own hived testnet and database) → `e2e.xml` |

| Slot | Steps | Time |
|---|---|---|
| quick, coverage | static, install, unit | about a minute |
| baseline | install, unit | |
| full, canary | static, install, unit, e2e | minutes |

`static` and `system` are unbound: AIDEV runs neither for a project. `coverage` repeats
quick: there is no coverage tooling for SQL, and preflight needs the slot bound.

## The runtime image

Every suite runs in the digest-pinned
`registry.gitlab.syncad.com/hive/l2_framework/aidev-tests` image of
`runtime/Dockerfile`, as `docker run --network none --user 1000:1000 -v <workspace>:/work`:
the HAF **testnet** image (its PostgreSQL, hive_fork_manager with the L2 primitives,
hived) with the entrypoint cleared, plus git, shellcheck, sqlfluff, rfc8785, psycopg,
poetry and the HAF test-tools harness (a HAF checkout at the image's commit under
`/haf_src`, its `tests/integration/haf-local-tools` env installed) — everything
`scripts/run_e2e_test.sh` installs into a CI container at run time, baked in because the
suites run without network. It is hive/haf's own runtime pattern: `run-checks.sh` starts
PostgreSQL through `/home/hived/docker_entrypoint.sh --execute-maintenance-script=…`,
which needs the image's sudo-capable `hived` user, **uid 1000** — the uid AIDEV's hosts
run the container as; under any other uid the PostgreSQL-backed steps fail with that reason.

Run a slot by hand the way AIDEV does:

```bash
docker run --rm --network none --user 1000:1000 -v "$PWD:/work" -w /work \
  registry.gitlab.syncad.com/hive/l2_framework/aidev-tests@sha256:<digest from project.yaml> \
  .aidev/run-checks.sh quick static install unit
```

### Re-pinning

`runtime/Dockerfile` is the image's only input (`environment.inputs`): its `FROM` pins the
HAF testnet image by digest and `HAF_COMMIT` the matching HAF source for the harness;
move the two together. A Dockerfile change needs a rebuild and the new digest in
`project.yaml`'s `environment.image` in the same commit (AIDEV refuses a commit that
moves one without the other):

```bash
.aidev/runtime/build.sh --push   # registry digest if aidev-<input hash> exists, else build + push
```

Build through the region's registry cache on a fleet host (`AIDEV_IMAGE_CACHE_BY_REGION`,
see aidev's docs/operations/onboarding-an-external-project.md, *Images*); from a
workstation the script builds straight from registry.gitlab.syncad.com.
