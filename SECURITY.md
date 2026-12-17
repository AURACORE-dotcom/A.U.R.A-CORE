# Security Policy

AURA Core is young software. Mainnet has been live since 14 December 2026.
It has had in-house fuzzing and attack testing and two internal AI-assisted
code reviews, but no independent (third-party) audit yet.

## Reporting a Vulnerability

Please report security problems **privately** using GitHub's
"Report a vulnerability" button on the Security tab of this repository
(https://github.com/AURACORE-dotcom/A.U.R.A-CORE/security/advisories/new).
Don't open a public issue for them.

Bugs that are not security problems (crashes you can't exploit, wrong
explorer output, install trouble) are welcome as normal issues.

## Scope

- AURA Core (this repository): node, wallet, GUI, mining and P2P code.
- AURA Pay, the AURA web/phone wallet, and the wallet server it talks to
  (aura-wallet-api.py). Report AURA Pay problems the same way, here.

Out of scope: denial of service by flooding public servers with traffic, social
engineering, and bugs only in unmodified upstream Bitcoin Core (report those to
Bitcoin Core, and tell us too).

## Bug bounty

Serious security bugs reported privately earn a reward of up to
**500 AURA**, paid from the dev fund (a 2-of-3 multisig, so two keyholders must sign
each payment). The amount
depends on severity: bugs that could steal or create coins, split the chain
or crash many nodes earn the most. To qualify, report privately first and
give us time to fix it before telling anyone else. Test only on your own
nodes (for example a private regtest or a node you run), never against
other people's nodes or coins. The public testnet has been switched off.
