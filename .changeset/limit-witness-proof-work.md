---
'didwebvh-ts': minor
---

Limit witness proofs per published version to the size of its governing witness list, rejecting overfull proof files before verifying witness signatures. Verify proofs by walking backward through the log so that valid later approvals can be reused for earlier entries, while respecting witness rotation.

Witness rejection diagnostics are now scoped to the signed version. Older proofs from witnesses with verified later proofs are reported as duplicates without being re-verified.
