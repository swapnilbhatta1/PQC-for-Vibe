# PQC-for-Vibe 2

For project crypto work, use the local `pqc-for-vibe` skill under `.agents/skills` or `.claude/skills`. In the SDK source tree see the root SKILL.md. Check the installed version and existing key store before changing code. Never print or send private keys to an agent. Never re-provision an existing project as a recovery step.

Use default X-Wing for new application envelopes and Ed25519 + ML-DSA-65 for new hybrid signatures where protocols permit. Bind record-specific AAD. Use a SecretKeyHandle or explicitly identify the signing suite for raw secrets. Check both signatures and trusted key IDs. Use shared atomic nonce tracking for distributed webhook receivers. Preserve external protocol compatibility.

Run the project's tests and review scanner coverage. Treat scores as hints only. Consult SECURITY.md for limits. No independent audit or NIST certification is claimed.
