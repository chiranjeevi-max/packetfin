# Registry provenance

Packetfin's MAC, service-name and IP protocol-number tables are generated from
the authoritative registries below by `tools/gen-names`. The generated Rust
files record the same facts in their headers. Do not hand-edit them.

## IEEE MA-L (OUI)

- Source: https://standards-oui.ieee.org/oui/oui.csv
- Retrieved: 2026-12-21
- Source SHA-256: `dbf8be7e759adefe554302765254216316311b30c6861f9168fbba9965b880ab`
- Entries used: 40765
- License: IEEE's public MA-L listing. Only the factual 24-bit
assignment and organization-name mapping is retained; the source CSV is
not committed. See the source URL for IEEE's terms; this project does not
reproduce a separate IEEE copyright notice.

## IANA Service Name and Transport Protocol Port Number Registry

- Source: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv
- Retrieved: 2026-12-21
- Source SHA-256: `4247da705f2f415e1f3077a620b0870ba6483af462362e06c31ba40a003b5598`
- Entries used: 5960 TCP, 5568 UDP: per transport, the first named row
covering the port (the registry lists the primary name first)
- License: IANA and IETF dedicate the protocol registries to the public
domain under CC0 1.0 (Joint Statement, 2021-11-10).

## IANA Assigned Internet Protocol Numbers

- Source: https://www.iana.org/assignments/protocol-numbers/protocol-numbers-1.csv
- Retrieved: 2026-12-21
- Source SHA-256: `ba37fe0a4e01e45fe172f212ade37b908f4d56bbab0be9a97423bcfb9b8271a9`
- Numbers named: 249: the row's keyword, or its "Unassigned" or
"Reserved" status when it has none
- License: IANA and IETF dedicate the protocol registries to the public
domain under CC0 1.0 (Joint Statement, 2021-11-10).

## Short MAC labels

Wire registries carry organization names only. Packetfin derives the short
label shown in `Source (resolved)` by taking the first whitespace-delimited
token of the organization name before the first comma. This is Packetfin's
derivation, not a registry value.
