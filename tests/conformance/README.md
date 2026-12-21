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
