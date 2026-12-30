# VDK-SANDBOX-002 (local candidate only)
Add an opt-in, Linux laboratory single-process tool-only profile. The previously
published profile and verification engine remain unchanged. No production claim.
- Generate a native-architecture libseccomp BPF filter denying clone, clone3,
  fork, vfork, unshare and setns. Load using bubblewrap before worker exec.
- Refuse launch if library, syscall resolution, rule generation or filter
  loading fails. Never fall back to the multiprocess profile.
- Verify ordinary read/submit, process and thread creation refusal, failure
  behavior, profile metadata and existing regressions.
- Keep aggregate resource and hostile-code qualification blocked. This filter
  is a narrowly scoped denylist, not a comprehensive syscall policy.
- No additional remote publication without explicit candidate approval.
