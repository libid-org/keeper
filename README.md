# keeper

Permissionless keeper that keeps Google's and Telegram's JWT signing keys
trusted on chain: it obtains MPC-TLS notarized readings of each issuer's JWKS
from a libid notary and submits `rotate()` to its roots contract
(`GoogleJwtRoots`, `TelegramJwtRoots`) on every configured network, paying
the Notary Fee. A network names its roots contracts as `google_jwt_roots`
and `telegram_jwt_roots`, inline or in its chain-configurations file's
`[contracts]`; the keeper serves the issuers a network has.

Telegram compresses some JWKS replies even when the request asks for none,
and the contract refuses an encoded reply. The keeper ends such a session
before the notary signs and reads again, a bounded number of times. A session
starts with KOS; after a setup that fails, the next one uses SoftSpoken.

Configuration is one `keeper.toml`; the container image and how to run it
are described in `Dockerfile`.

When a network names no contract for an issuer, the keeper logs a warning at
start with the network and the issuer.

## A failed tick

`once` exits non-zero when a read, a notarization or a send fails, when a gas
signer is under its floor, and in three more cases:

- **A reading of another key set.** An issuer's backends can disagree, so the
  notarized reading can differ from the poll. The keeper then submits nothing.
  The tick fails if a published key is not trusted on chain, or if its renewal
  has been due for more than 6 hours. A key published within the hour can fail
  one tick this way.
- **An untrusted key whose rotation waits.** A published key is not trusted on
  chain while a hold or the rotation cap still runs: sign-ins with it fail. The
  keeper submits nothing until the wait ends. A dry run only logs it.
- **An old chain.** The node's latest block is more than an hour older than
  the host's clock. A local chain that mines only on demand gets there when
  idle.

## Fee cap

Each network entry sets `max_fee_per_gas`, the most wei per gas a send may
offer, as a decimal string:

```toml
[[networks]]
network_file = "networks/eden-testnet.toml"
rpc_url = "https://..."
max_fee_per_gas = "20000000000"
```

The gas signer signs a rotation only once its fee is filled from the node's
quote and is at most the cap. Above the cap, the rotation fails before it is
signed, the tick counts an error, and `once` exits non-zero.

The cap bounds the filled max fee, which alloy fills as twice the latest base
fee plus the priority fee (a legacy fill: the node's gas price). So set the
cap to at least twice the highest base fee a rotation should still go through
at; the fee actually paid stays near the base fee plus the priority fee.

A rotation still pending from an earlier tick is replaced, never sent beside:
the next one takes the same nonce, at twice the quoted fees where the node asks
for more than the first one's, doubled again as often as it asks, up to the cap. A
network with a rotation sent and not confirmed gets no other send in that tick.

A tick sends at
most one rotation per roots contract, so on an hourly schedule a roots
contract's gas costs at most 24 × the rotation's gas limit × the cap a day,
on top of the Notary Fee each rotation pays.

## End-to-end test

The real rotation path: two published notary images, one that sets sessions up
with KOS and one that does with SoftSpoken, the contract stack
`libid-deploy` lays down on anvil, and Google's live key set; Telegram's
joins once chain-configurations deploys its roots. `compose.yaml`
is the stack; the test runs on the host and reads `e2e/local-dev.toml`,
chain-configurations' published network file unmodified, through the
keeper's own `network_file`. That file names the chain by its compose
service name, so the test's entry sets `rpc_url` to the port compose
publishes on the host.

Needs Docker with Compose v2.7 or later (`up --wait` over a one-shot
service), a Rust toolchain, and network to Google's key endpoint.

```sh
docker compose up -d --wait --build
cargo test --test e2e_real -- --ignored --nocapture
docker compose down                                # a fresh chain per run
```

CI runs the same commands (`.github/workflows/ci.yml`, job `e2e`). When
something fails, `docker compose logs` has every service's output.
