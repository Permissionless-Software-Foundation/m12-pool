# Join the pin network — the short version

This is the plain-language companion to
[`human-operator-join-guide.md`](./human-operator-join-guide.md) (the thorough
version). That doc has every command, flag and gotcha. This one is the story,
top to bottom, in one sitting. When you want the detail, follow the section
links marked **→ details**.

## The deal, in 60 seconds

You dedicate a machine to holding files and serving them to the network.
Once per epoch (a couple of days), the network scores every node on four
things — uptime, retrieval, probe health, cross-checks — and splits a
~50,000-sat pool by score. You sign one short message per epoch attesting
the scores you measured. You pay nothing to join; you need a little BCH
(~25,000 sats if you run your own canaries, less if you don't).

## Step 1 — Make your payout wallet

This is where your sats will land. It takes two minutes.

```bash
cd /path/to/psf-bch-wallet
node psf-bch-wallet.js wallet-create -n <your-wallet-name> -d "my payout wallet"
node psf-bch-wallet.js wallet-addrs -n <your-wallet-name>
```

That last line prints your cashaddr. Save it: you'll paste it into your
node's config in Step 2.

**One rule, for life:** the file `.wallets/<your-wallet-name>.json` holds your
mnemonic. It never goes into chat logs, screenshots, git commits, or a ticket
anywhere. Anyone who reads it owns your money. → details: guide §1.2

## Step 2 — Tell your node about the mesh

Your node already runs `ipfs-file-pin-service`. It needs three things in its
environment:

| Variable | Set it to | Why |
| --- | --- | --- |
| `PAYOUT_ADDRESS` | your cashaddr from Step 1 | where your sats go. Without it, sats go to a PSF address — not yours |
| `CONNECT_PREF` | `direct` if your box has a real public address, otherwise leave default | how your node connects |
| `ANNOUNCE_MULTIADDRS` | *usually leave it unset* | only if you must advertise a specific address — and if you set it, **check Step 3 carefully**: on some versions it silently mutes announcements (**→ details §2.2**) |

Restart the service the honest way — `docker compose down` then `up -d`, not
`restart` (**→ details §6.2** explains why).

## Step 3 — Prove you're alive

Two checks, ten seconds each:

```bash
curl -s localhost:5031/ipfs/ | head -c 400    # you want a 12D3KooW… id + multiaddrs
docker compose logs file-service | grep -A2 connectedPeers
```

If `connectedPeers` shows `[]`, your node isn't actually in the mesh — do the
`down`/`up -d` dance. If peers start appearing, you're in, and the network's
scoring collector will start "hearing" your node every ~2 minutes. You never
have to think about this again until Step 5.

**Never delete the `.ipfsdata` directory.** Your node's identity lives in
there. Wiping it gives your node a brand-new identity, and the network reads
that as your node being offline the whole epoch — your score craters. This is
the single most expensive mistake a new operator can make. → details §6

## Step 4 — Get measured (the part where you do nothing)

For the epoch window, just keep the machine on. Everything else happens
without you: files get pinned against your node, retrieval is tested, your
announcements log your uptime. Your score for the window is a blend:

- **50% retrieval** — can the network fetch the pinned files from you?
- **30% uptime** — did your node keep announcing? (an unannounced gap over an
  hour costs you; shorter gaps are forgiven)
- **15% probe health** — does the public API answer correctly?
- **5% cross-check** — do your answers agree with other nodes?

**Your machine, behind a firewall?** That's fine — one of the two existing
nodes runs that way. Your node serves files through the network's public
relay, so you need zero port-forwarding. The one wrinkle: the probe health
check likes to reach your API on port 5031 directly, which a firewalled node
can't serve from outside. That's a 15% dimension, and how the network handles
that for third nodes is on the onboarding todo — worst case you announce a
direct IPv6 address (most home connections have one) or forward one port.
→ details: guide §1.5

## Step 5 — Claim what you earned

Once per epoch, the scoring room exchanges attestation messages: you sign one
with your wallet (a one-liner with `msg-sign`), everyone verifies everyone
else's, and a settlement transaction pays the pool split —
**→ details: guide §4.2** has the exact commands.

Then check your money:

```bash
node psf-bch-wallet.js wallet-balance -n <your-wallet-name>
```

More than before? Your payout landed. Want to see it on-chain rather than
trust a balance number — → details: guide §5.3 walks through three ways,
down to reading the raw transaction.

## The six things that actually matter

1. **Keep the machine on.** Uptime is 30% of your score; a full day offline
   in a 2-day epoch costs you about 15 points, and points are sats.
2. **Never wipe `.ipfsdata`.** See Step 3.
3. **Behind a firewall is fine.** Public VPS not required.
4. **A reboot costs nothing** if announcements resume within an hour. Don't
   fear restarting; fear long outages.
5. **Secrets stay in `.wallets/` and nowhere else.** Anyone reading your
   mnemonic owns your wallet — including past you, if you pasted it into chat.
6. **Verify your own payouts.** A balance number is a promise; a txid you
   looked up yourself is a fact. → details: guide §5.3

*Stuck? Ask in the scoring room — that's where the operators coordinate.*
