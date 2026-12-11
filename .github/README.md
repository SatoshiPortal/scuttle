# Scuttle

Scuttle is SatoshiPortal's fork of [Bark](https://gitlab.com/ark-bitcoin/bark), Second's implementation of the Ark protocol on bitcoin. It runs in production as the Ark backend of the BULL and Bitcoin Jungle wallets.

Scuttle adds on-chain expiry payouts, so an owner who stays offline past a coin's expiry is paid on-chain; external threshold cosigners for round refreshes; and `posd`, a point-of-sale and Lightning Address service. We intend to propose these changes upstream.

- [Scuttle 1.1.0](https://github.com/SatoshiPortal/scuttle/releases/tag/scuttle-1.1.0): the latest release, with the full list of differences from upstream Bark.
- Source: branch `scuttle`, based on Bark 0.9.1. The `master` branch mirrors upstream.
- Cosigners: [SatoshiPortal/cosignerd](https://github.com/SatoshiPortal/cosignerd), a fork of Second's [cosignerd](https://gitlab.com/ark-bitcoin/cosignerd).
- Building: [BUILDING.md](https://github.com/SatoshiPortal/scuttle/blob/scuttle/BUILDING.md). Upstream's own README: [README.md](https://github.com/SatoshiPortal/scuttle/blob/scuttle/README.md).

## Security

Report vulnerabilities in Scuttle privately through this repository's [Security tab](https://github.com/SatoshiPortal/scuttle/security/advisories/new), not to Second.

## Credits

Created by Francis Pouliot. Point-of-sale service by Lee Salminen, contributions from Azad. Built on the work of the Bark team at Second. MIT license, like Bark.
