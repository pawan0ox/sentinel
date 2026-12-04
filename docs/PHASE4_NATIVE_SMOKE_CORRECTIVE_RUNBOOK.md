# Phase 4 corrective Kali smoke

Run once from an ordinary-user native Kali shell with the existing source share, evidence share, local ext4 checkout and tested Python environment. The wrapper embeds the exact corrective candidate digest and checks all 173 paths. It creates a fresh timestamped session, verifies the destination backup, transfers only manifest paths, verifies before and after execution, runs the bounded smoke and exports the result from Kali local storage. Earlier sessions and the archived failure remain intact.

```bash
runner=/media/sf_Sentinel/benchmark-results/phase4-native-smoke-correction-20261203/kali-owner.sh
printf '%s  %s\n' '4b5a8c42556b3acc798f4e0573379014c0206b081e44ac01cf9896fef95c442b' "$runner" |
  sha256sum -c - && bash "$runner"
```

Use `SENTINEL_PYTHON` only if the existing Kali dependencies use a different interpreter. Check the printed `Native session` and `Verified export` paths. The smoke has a 60-second outer timeout and a five-second escalation interval. A checksum or dependency failure before smoke leaves the local session available for diagnosis. Once a smoke is attempted, the wrapper exports its available JSON, SQLite, logs and source proof even if a gate fails or the report is incomplete. Avoid automatically repeating a nonpass.

Verify `SHA256SUMS` again against the new folder under `/mnt/d/skills/Sentinel_evidence`. Retain the archive, verify the backup inventory and the separately archived before/after source logs, then inspect `native/smoke.json` and reopen SQLite read-only. The expected decision requires 14 true gates, native and post-source exit 0, the exact persisted SEN-103 relationship, a recorded non-baseline owned TCP event matching its procfs endpoint and inode, audit mode without an executed BLOCK, and complete shutdown. Production socket attribution can remain conditional, so SEN-105 is outside this gate. Physical USB is optional. [Correction report](PHASE4_NATIVE_SMOKE_CORRECTION.md)
