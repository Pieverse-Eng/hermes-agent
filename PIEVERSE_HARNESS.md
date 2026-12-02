# Pieverse Harness

The 0.21.5 refresh targets upstream commit
`130b8f2c5dbca93a81aa396dd2ba44420d78f6f0`. It carries the hosted overlay of
Pieverse `f314d182f410ae5d7f1786745c17e58a1ec79a70`, re-ported onto upstream's
module layout (where upstream split a module, each Pieverse change lives in the
module that now owns the code). The serving 0.20.0 fork was based on
`863e31318553cda8ad61df681d08175364d4164b`. Platform pins a new revision only
after its candidate image passes the hosted compatibility gates.

The Pieverse harness is intentionally limited to hosted-platform integration:

- additive managed configuration for platform-owned plugin and skill lists;
- hosted-tenant onboarding behavior;
- internal platform control APIs for runtime sync, pairing, reload, status, and
  session prewarming;
- compatibility between bundled messaging plugins and Pieverse
  channel-gateway, including LINE, Telegram proxying, and the managed
  WhatsApp plugin;
- `/v1/runs` requests without `instructions` use the configured global
  `agent.system_prompt`, as messaging channels do;
- the hosted `/pieverse-byok` command and its plugin-command dispatch support;
- CertiK-backed security checks for user-installed and external skills while
  trusting image-managed platform skills.

Photon lifecycle and health monitoring use the upstream implementation. The
fork does not carry the retired core LINE adapter or old Photon watchdogs.

Future upstream refreshes should start from the selected upstream commit and
reapply the current harness as a curated overlay, rather than merging the
historical fork graph. Resolve conflicts in favor of the new upstream
architecture, then port only the hosted-platform behavior described above.
