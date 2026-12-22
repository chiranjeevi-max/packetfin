# Protocol conformance cases

Each entry in the [registry](../../crates/packetfin-testkit/src/conformance.rs)
names one complete stdout and the definition behind it. The harness compares
a registered case with its reviewed file instead of [the stored
golden](../golden), which stays intact; every other case uses the golden.
Suite normalization and the exit status check apply as usual.

To add a case, derive the expected values from the [capture](../fixtures) and
the specification or registry that governs them, and record the frame
numbers, the calculation and any display decision below. Store the complete
output under the same relative path as the golden, register it, and run
`tools/check`. The registry tests reject an entry whose golden already
agrees, so when a later golden matches the reviewed output, remove the entry
and its file together.

## Frame times

A frame's delta is the time since an earlier frame's timestamp: the previous
frame the output decoded for the captured delta (`frame.time_delta`, the
`-t d` column), and the previous displayed frame for the displayed delta
(`frame.time_delta_displayed`, the Delta column). Renumbering never changes
which frame came before. `-M` restarts frame numbers and a two-pass read
filter (`-2 -R`) numbers only the frames it keeps; in both cases the frame
shown as 1 is not the first frame of the file, so a rule that looks the base
up by number measures from the wrong frame.

`dns-pairs` holds three query and response pairs at 0, 0, 1.00, 1.01, 2.00
and 2.01 s.

| Case | Expected result |
| --- | --- |
| `dns-pairs/dns-link-fields-m1` | `-M 1` makes every frame frame 1. The deltas are the real gaps: none, 0, 1.000000, 0.010000, 0.990000, 0.010000. |
| `dns-pairs/summary-sparse-r` | The filter keeps the second pair. Its response is printed as frame 2, 0.010000 after the query printed as frame 1. |
| `http-links/summary-sparse-r` | The filter keeps the responses in frames 2, 5, 7, 8, 13 and 16, at 1, 4, 6, 7, 12 and 15 µs. Each delta is the gap to the response before it: none, 3, 2, 1, 5 and 3 µs. |

## Service names

The [IANA service-name and port-number
registry](https://www.iana.org/assignments/service-names-port-numbers/) lists
each assignment as a separate row per transport, primary name first; an alias
follows the primary with a note that it duplicates it. A port is named by the
first named row for its transport, so an alias never replaces the primary
name, and TCP and UDP keep their own assignments.

| Case | Expected result |
| --- | --- |
| `names-services/summary-names-services` | Frame 1 is UDP from 1234 to 80. Port 80 is registered as `http`, with `www` and `www-http` as aliases, so the destination is `http(80)`; 1234 is `search-agent`. |

## ICMPv6 code names

[RFC 4443](https://www.rfc-editor.org/rfc/rfc4443) names the codes of
Destination Unreachable (section 3.1), Time Exceeded (section 3.3) and
Parameter Problem (section 3.4), and the [IANA ICMPv6
registry](https://www.iana.org/assignments/icmpv6-parameters/) lists the same
names. The summary Info shows the code's name in parentheses after the type,
the same text the detail view gives the Code field, whether or not the
protocol tree is built. Packet Too Big has no named codes (section 3.2), so
its Info is the type alone. A `[Malformed Packet]` marker still follows.

| Case | Expected result |
| --- | --- |
| `icmpv6-error/summary` | Frame 1 is type 1 code 3, `Destination Unreachable (Address unreachable)`; frame 3 type 3 code 0, `Time Exceeded (Hop limit exceeded in transit)`; frame 4 type 4 code 0, `Parameter Problem (Erroneous header field encountered)`; frame 5 type 1 code 0, `Destination Unreachable (No route to destination)`. Frame 2, Packet Too Big, is unchanged. |
| `icmpv6-truncated/summary` | Frames 24 to 28 are type 1 code 3 and read `Destination Unreachable (Address unreachable)`, the first three followed by the malformed marker; frame 30 is type 4 code 0, `Parameter Problem (Erroneous header field encountered)[Malformed Packet]`. |

## Relay agent Flags suboption

The Flags suboption of the relay agent information option is one octet
([RFC 5010 section 3](https://www.rfc-editor.org/rfc/rfc5010#section-3)):
its high bit is the Unicast flag and the other seven are reserved. A
suboption of another length is reported with `length isn't 1`, and its first
octet is still decoded as the Flags octet, since that is the octet the
sender meant as flags.

| Case | Expected result |
| --- | --- |
| `dhcp-option-82/detail-tree`, `json-tree`, `pdml-tree`, `ek-tree` | Frame 5's suboption 10 has length 2 and value `05 06`. Its Flags show `0... .... = Unicast flag: Broadcast` and `.000 0101 = Reserved flags: 0x05`, followed by the error `length isn't 1`, between the `length isn't 4` errors of suboptions 5 and 11. The EK entry is the golden with that one expert added. |
| `dhcp-option-82/dhcp-fields` | Frame 5's `dhcp.bad_length` column has four occurrences, one for each of suboptions 4, 5, 10 and 11. |
