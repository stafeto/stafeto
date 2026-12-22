# CI probe groups

`ci-scope` feeds the workflow matrix. A full run includes `net-1` and
`net-2`, six `guests-N` groups and `layer-walk`. The aggregate check `ci`
requires the matrix to succeed and checks the new names on full runs.
Network changes select both network groups in the short tier. Drafts keep
the host check unless `full-ci` is selected. The break family remains `net`.

The scheduler places the longest remaining probe in the lightest group,
separately for guests and network probes. It assigns groups before filtering
breaks. The two long layer walks have a separate job: their rounded medians
are 720 and 600 seconds. Ordinary guest probes must stay below 600 seconds.
The local pool runs the same probes once, so its pinned list stays unchanged.

Save successful job logs as `DIR/RUN/JOB.log` (one directory per run).
Use `gh api --allow-escape-sequences repos/stafeto/stafeto/actions/jobs/ID/logs > DIR/RUN/JOB.log`.
Run `cargo xtask ci-weights DIR` to inspect the plan and add `--write` to
update the table. Each run contributes its median successful time per probe.
One sample keeps the previous estimate. Review the retry maxima separately.
`cargo xtask ci --plan --jobs 2` reports lane estimates. These exclude runner
setup, queue time, retries and work outside the probe lanes.
