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

## DNS names

A label is any string of octets ([RFC 2181 section
11](https://www.rfc-editor.org/rfc/rfc2181#section-11)), so a dot or a
backslash inside one is data. Presentation form ([RFC 1035 section
5.1](https://www.rfc-editor.org/rfc/rfc1035#section-5.1)) quotes such a
character with a backslash: the one-label name `a.b` reads `a\.b`, and a
backslash octet reads `\\`. Without the quoting the one-label name `a.b` and
the two-label name `a` + `b` print the same. Other octets keep the escapes
the name text already used (`\001`, `\033`, `\177`). The name length
counts wire octets: label octets plus one dot between labels.

The SOA RNAME encodes a mailbox ([RFC 1035 section
8](https://www.rfc-editor.org/rfc/rfc1035#section-8)): its first label is the
local part, which may hold dots, and the rest is the domain. The mailbox
field joins them with `@`.

When a name cannot be read (a compression pointer that loops, [RFC 1035
section 4.1.4](https://www.rfc-editor.org/rfc/rfc1035#section-4.1.4), or a
name over the 255-octet limit of section 3.1), the name field shows a
placeholder in angle brackets. The placeholder is not a name, so the name
length and label count fields are absent.

The `dns,tree` statistics count a query's name length under Qname Len and
its label count as its level: one to three labels are the first to third
level, more are the fourth. The root name is zero octets long and has no
level; a placeholder has neither a length nor a level.

In `-T fields` output each backslash is doubled again, so `a\.b` prints as
`a\\.b`.

| Case | Expected result |
| --- | --- |
| `dns-label-text/summary` | Frames 1 and 6 query the labels `a.b` and `c`: `a\.b.c`. Frame 2 queries the one label `a\.b` (four octets: `a`, backslash, dot, `b`): `a\\\.b`. Frame 6 is frame 1 with Ethernet padding. Frame 7, a root query, is unchanged. |
| `dns-label-text/dns-fields` | Frame 1: `a\.b.c`, 5 octets, 2 labels. Frame 2: `a\\\.b`, 4 octets, 1 label. Frame 3 is an SOA answer whose RNAME labels are `john.doe`, `example` and `com`: RNAME `john\.doe.example.com`, mailbox `john.doe@example.com`. Frame 5's name is a label followed by a pointer to its own offset: the loop placeholder, with no length or label count. Frame 6 repeats frame 1. Frame 7, `<Root>` with 0 octets and 0 labels, is unchanged. |
| `dns-label-text/dns-tree` | Queries in frames 1, 2, 5, 6 and 7. Qname Len holds 5, 4, 5 and 0 (frames 1, 2, 6, 7; frame 5 has no length): count 4, average 3.50, maximum 5. Frames 1 and 6 are second level, frame 2 first level; frames 5 and 7 have no level. |
| `dns-malformed/dns-fields` | Frame 6's name is a pointer to its own offset, and frame 7's name is four 63-octet labels and the root, 257 octets. Both show their placeholder with no length or label count. |
| `dns-malformed/dns-tree` | Twelve queries have a readable name, each one label long: Qname Len counts 12 values (average 2.33, maximum 5) and the first level 12. Frames 6 and 7 add neither. |
| `xml-escape/pdml-escape` | The query name is one 9-octet label: `a`, backslash, `b`, 0x01, `c`, 0x1b, `d`, 0x7f, `e`. The backslash is quoted, giving `a\\b\001c\033d\177e` in the `dns.qry.name` and `dns.resp.name` lines the case compares. The stored output is the golden with only those two lines changed. |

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

## Geneve columns

A Geneve header's Protocol Type names the protocol that follows it ([RFC
8926 section 3.4](https://www.rfc-editor.org/rfc/rfc8926#section-3.4)). Each
Geneve layer that carries a decoded protocol puts `Geneve/` before the
Protocol column and `Encapsulated <type>, ` before the Info column,
outermost first. When nothing inside the layer decodes, the columns are
`Geneve` and `Encapsulated <type>`, with no trailing separator; a
`[Malformed Packet]` marker follows directly.

| Case | Expected result |
| --- | --- |
| `geneve-tunnel/summary` | Frame 3 declares 8 option octets and captures 4; frame 5 ends inside the VNI. Both read `Geneve` and `Encapsulated Transparent Ethernet bridging[Malformed Packet]`. Frame 4's Protocol Type 0x1234 is not decoded: `Geneve`, `Encapsulated 0x1234 (unknown)`. Frame 10 carries 10 octets of an inner Ethernet header: `Geneve/Ethernet`, `Encapsulated Transparent Ethernet bridging[Malformed Packet]`. The frames with a decoded inner protocol are unchanged, among them frame 11, Geneve inside Geneve: `Geneve/Geneve/ICMP`, each layer's caption in turn before the ICMP Info. |

## Following HTTP without reassembly

With TCP reassembly off, each segment is decoded on its own. The follow
output shows every HTTP byte once, in the segment that carried it: a header
section is one record and the body bytes in its segment another ([RFC 9112
section 6](https://www.rfc-editor.org/rfc/rfc9112#section-6)). A body that
arrives in a later segment is a record there, and no record is printed for
bytes that are not present.

| Case | Expected result |
| --- | --- |
| `follow-http/follow-http-no-desegment` | Frame 5 carries a response header section with `Content-Length: 5` and frame 6 its body `hello`, followed as a 38-byte and a 5-byte record. Frames 10 and 13 carry chunked header sections whose chunks arrive in frames 11 and 14; their records follow each header directly, with no empty record between. |
