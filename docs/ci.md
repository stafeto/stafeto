# CI shares and probe groups

`ci-scope` names the areas of a run (the groups of `ci`, `doom-probe`,
`nginx-probe` and `pkg`), packs every probe, step and command of those areas
into shares and feeds them to the workflow matrix, one job each
(`xtask/src/ci_shares.rs`). The aggregate check `ci` requires the matrix to
succeed, and on full runs the names of the areas. Drafts keep the host check
unless `full-ci` is selected.

The shares are packed by the times of `tests/ci/job-times.tsv`, the longest
unit first, and at most 70 shares. The size of a share is what a run of 14
minutes leaves after the job `build` and the start of a share; a run that needs
more than 70 such shares makes them larger. A unit with no row
takes a large default; a unit longer than the limit has a share of its own. `pkg-ci` is two units, `pkg-ci index` and
`dist-licenses`: together they are `cargo xtask pkg-ci`.
Probes run in the lanes of a group, two at a time; budget probes have shares of
their own and run one at a time. Host tests hold every job of
`tests/ci/full-run.txt` in exactly one share. The local pool runs the same
probes once.

Every command of `cargo xtask` and every `break-*` feature runs in a request
or has a line with its reason in `tests/ci/unrun.txt`. The host test `ci_reach`
of `xtask` reads the sources, walks from the jobs of `boot_jobs`, the steps of
`ci` and the commands of the workflow, and fails for a name that the walk and
the file both leave out. `cargo test -p xtask -- ci_reach::table --ignored
--nocapture` prints every name with where it runs. A new probe needs a job in
`boot_jobs` (with its seconds in `tests/ci/job-times.tsv`) or a step of `ci`.

A full run (a merge batch, the merge queue, the label `full-ci`, a release
branch) also has the four jobs of `deep`: the deliberate breaks of
`lib/datafs` dealt to three of them, and those of the drivers and of the other
crates (`cargo xtask ci-deep PART`; the last are the table of `cargo xtask
crate-breaks`, one host test and the words of its failure for each). The host
tests of `lib/datafs` are dealt too: `datafs-1` runs the one heavy
test that walks a whole disk (it runs its cases side by side), `datafs-2` every
other. All are host tests, so they run
beside the job `build`, and the job `ci` fails when one of them does.

The two clippy steps are not in the shares: the job `lint` runs them on every
run, one runner each (`cargo xtask ci-lint programs` and `kernel`). They need
nothing from the job `build` and start with it. The kernel's step also runs
`wcet keys` on a copy of `tools/wcet/bounds.toml`, so that a request, a draft
included, shows a loop whose row no longer matches it.

Every run of QEMU prints one line, `== qemu: wall 12.3 s cpu 8.1 s`, on the
output of its job: the time from its start to its end and the CPU time of the
process (`-` where the host has no /proc). The workflows set nothing of the
release profile: the level of the debug information changes the code of the
kernel, and ci tests the code that ships.

A variable of a workflow that reaches the compiler changes what is tested.
Speed settings go into `Cargo.toml`, for every build of the tree, or nowhere.
The host test `the_workflows_set_nothing_for_the_compiler` fails for
`CARGO_PROFILE_` and `RUSTFLAGS` in the workflows and actions.

A share makes the files under `target/` that several jobs read (the development
keys, the probe CA) before its first job (`ci_shares::seed`), and a host test
asks for the maker of every path under `target/` that the sources name.

A share takes two second runs of `Timing` probes at most. The whole run takes
two for each group that boots probes: each share names its count in an artifact
`timing-retries-*`, and the job `ci` fails when the sum is over the limit.

Save successful job logs as `DIR/RUN/JOB.log` (one directory per run).
Use `gh api --allow-escape-sequences repos/stafeto/stafeto/actions/jobs/ID/logs > DIR/RUN/JOB.log`.
A probe builds programs before it boots them, and one cargo build runs at a
time in a share. `tests/ci/unit-builds.tsv` holds, for each probe, the builds it
needs with their seconds, and the seconds it takes besides them; the plan counts
each build once a share, as serial time. `ci-weights DIR --write` renews that
table too, from the logs of the shares, one directory a run.

## HVF

No run of `ci` has HVF, so `cargo xtask hvf` runs by hand on a Mac with Apple
silicon, about 21 minutes (`docs/debugging.md`, "Under HVF"). It runs

- before each release tag;
- after each update of macOS or QEMU on that Mac;
- for a change of `karch/`, `kernel/src/arch/`, the code of interrupts, the
  timer, the idle CPU or the scheduler, or `kernel/src/ktest*`;
- otherwise once a day on `main`, when `kernel/` or `kcore/` changed.

It never runs while the Mac takes a measurement.

## Weights

Run `cargo xtask ci-weights DIR` to inspect the plan and add `--write` to
update the weights and the table of times. Each run contributes its median
successful time per probe. One sample keeps the previous weight and renews the
row of the table. The rows of steps and commands are written by hand. Review the retry maxima separately.
`cargo xtask ci --plan --jobs 2` reports the shares and lane estimates. These exclude runner
setup, queue time, retries and work outside the probe lanes.
