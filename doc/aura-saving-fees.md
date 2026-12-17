# Paying less in fees on AURA

AURA's quantum-safe signatures are large: each coin you spend adds about 1,360 vB to a
payment (about 980 vB for a compact address, once compact addresses are switched on). Each
person you pay adds only about 43 vB. So fees depend mostly on **how many coins** a payment
spends, not on how many people it pays. Two habits keep fees down. Neither needs a network
change and both work today.

Sizes below were measured on a test network with the AURA wallet (standard addresses; compact
in brackets).

| What | Size |
|---|---|
| One payment from one coin (1 coin in, payment + change out) | 1,456 vB (1,074) |
| Ten payments sent one by one | 14,560 vB (10,740) |
| The same ten payments in one transaction (2 coins in, 11 outputs) | 3,202 vB (2,437) |
| Combining 5 coins into 1 | 6,849 vB (4,938) |

## 1. Pay many people in one transaction (batching)

Paying ten people in one transaction took 78% less space than ten separate payments. Pools,
exchanges, faucets and anyone paying several people at once should batch.

- Desktop wallet: Send, then **Add Recipient** for each person, then one **Send**.
- Command line: `aura-cli sendmany "" '{"aura1z...": 1.5, "aura1z...": 0.25}'`

Trade-off: everyone in the batch can see the other payments in that transaction, and they all
wait for the same confirmation.

## 2. Combine small coins when the network is quiet

Mining rewards and small payments leave a wallet holding many small coins. Spending them later
makes every payment large (and a payment can't spend more than about 120 coins at once).
Combining them into one coin in a quiet hour, at a low fee rate, keeps later payments small.

Be honest with yourself about what this saves: combining doesn't shrink the total amount of
data. Those coins cost the same space whenever they are spent. What it saves is **paying for
that space at a low fee rate** instead of during a busy time, and it makes later payments
small and fast.

- Command line, all coins into one fresh address of your own, at 1 sat/vB:
  `aura-cli -named sendall recipients='["'$(aura-cli getnewaddress)'"]' fee_rate=1`
- Desktop wallet: Settings → Options → Wallet → **Enable coin control features**, then on the
  Send tab pick the coins under **Inputs...** and pay one of your own addresses.

Trade-off: combining links those coins together publicly, so anyone can see they belong to the
same wallet. Don't combine coins you want to keep separate.

## 3. Compact addresses (proposed, not switched on)

A proposed upgrade (`doc/aura-compact-pq.md`) adds "compact" addresses with a smaller
quantum-safe signature (ML-DSA-44 instead of ML-DSA-65), making a typical payment about 26%
smaller. It has a lower security margin (NIST category 2 instead of 3) and is opt-in. It is not
switched on, and the wallet refuses compact addresses until the network enforces their rules.
