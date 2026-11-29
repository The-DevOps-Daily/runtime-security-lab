The first detection and enforcement run (2026-11-28, code_sha 412e263eef203869,
the code in the repository's first commit). It was repeated in full with the
final code, which added the falco-custom and tetragon-bare detection configs and
the kill-connect-syscall policy. The repeat is in results/detect and
results/enforce. The overhead rounds in results/overhead come from this first
session. Numbers here agree with the repeat; they are kept as evidence, and
analysis/summarize.py does not read them.
