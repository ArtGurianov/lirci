# Benchmark protocol (not run)

Use the same trusted demo Git SHA and immutable PostgreSQL/Alpine manifests on one Apple Silicon Mac. Pin Lima/Image SHA and record macOS, CPU, cores, RAM, free disk, VM CPU/RAM, Docker/Buildx/QEMU, Git/Python, actual guest apt versions and all input digests. Record network conditions and avoid unrelated loads. Collect wall/user/sys time (`/usr/bin/time -lp` or conservative equivalents), VM boot/provision time separately, job elapsed ms from the local receipt, peak RAM and available disk before/after; never use timings as release evidence.

For each concurrency `1/2/4`, record five runs per condition and retain each receipt:

1. **Cold:** five independent fresh private VMs provisioned from the same pinned image/config; no cached Docker layers/images. Record VM creation/start separately. If measuring from an already downloaded guest disk image, say so. Use only a disposable dedicated namespace; do not prune any project's daemon and do not conflate package provisioning or image downloads with jobs.
2. **Warm:** on the same isolated VM and commit, prime once (not recorded), then five normal runs with new output directories and no resume. Preserve this daemon's local cache.
3. **Resume:** on the same VM/commit, set the demo failure marker, record the first run, verify the expected synthetic failure, remove the marker and resume from exactly that checkpoint. For each of five repetitions retain both receipts, number and identity of reused/rerun jobs, warm state and times for both attempts. Do not report the second attempt as an equivalent full clean run.

Publish nothing from this private exercise without a separate GO. For internal comparison report raw samples, median and min–max (including failures/timeouts/invalid runs explicitly), cache condition, distinct VM startup/build and workflow time, reuse ratio, and a plain note that different concurrency may change load. Do not extrapolate UI or GH hosted performance from this demo.
