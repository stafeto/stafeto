# CI shares and probe groups

`ci-scope` names the areas of a run (the groups of `ci`, `doom-probe`,
`nginx-probe` and `pkg`), packs every probe, step and command of those areas
into shares and feeds them to the workflow matrix, one job each
(`xtask/src/ci_shares.rs`). The aggregate check `ci` requires the matrix to
succeed, and on full runs the names of the areas. Drafts keep the host check
unless `full-ci` is selected.

The shares are packed by the times of `tests/ci/job-times.tsv`, the longest
unit first, and at most 43 shares. The size of a share is what a run of 14
minutes leaves after the job `build` and the start of a share; a run that needs
more than 43 such shares makes them larger. A unit with no row
takes a large default; a unit longer than the limit has a share of its own. `pkg-ci` is two units, `pkg-ci index` and
`dist-licenses`: together they are `cargo xtask pkg-ci`.
Probes run in the lanes of a group, two at a time; budget probes have shares of
their own and run one at a time. Host tests hold every job of
`tests/ci/full-run.txt` in exactly one share. The local pool runs the same
probes once.

The job `build` also builds the crates that the images of the probes share, in
the profiles `release` and `light` (the step `probe dependencies`), so that a
share compiles only what its own programs and features add.

A share makes the files under `target/` that several jobs read (the development
keys, the probe CA) before its first job (`ci_shares::seed`), and a host test
asks for the maker of every path under `target/` that the sources name.

A share takes two second runs of `Timing` probes at most. The whole run takes
two for each group that boots probes: each share names its count in an artifact
`timing-retries-*`, and the job `ci` fails when the sum is over the limit.

Save successful job logs as `DIR/RUN/JOB.log` (one directory per run).
Use `gh api --allow-escape-sequences repos/stafeto/stafeto/actions/jobs/ID/logs > DIR/RUN/JOB.log`.
Run `cargo xtask ci-weights DIR` to inspect the plan and add `--write` to
update the weights and the table of times. Each run contributes its median
successful time per probe. One sample keeps the previous weight and renews the
row of the table. The rows of steps and commands are written by hand. Review the retry maxima separately.
`cargo xtask ci --plan --jobs 2` reports the shares and lane estimates. These exclude runner
setup, queue time, retries and work outside the probe lanes.
