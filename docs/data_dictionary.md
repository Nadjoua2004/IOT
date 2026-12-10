# IoT-23 Data Dictionary & Parsing Traps (Phase 1)

This document describes all 23 logical fields found in the raw IoT-23 Zeek (`bro`) `conn.log.labeled` files, verified directly against `CTU-IoT-Malware-Capture-1-1/bro/conn.log.labeled`.

## 1. Column Dictionary

| # | Column Name | Zeek Type | Target Parsed Type | Unit | Missing Code(s) | Meaning (Zeek `conn.log`) | Real Example |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 1 | `ts` | `time` | UTC `datetime` (+ raw float) | seconds (Unix epoch) | `-` | Timestamp of the first packet of the connection | `1525879831.015811` |
| 2 | `uid` | `string` | `string` | — | `-` | Unique connection identifier within a Zeek capture | `CUmrqr4svHuSXJy5z7` |
| 3 | `id.orig_h` | `addr` | `string` (IPv4/IPv6) | — | `-` | Originating (source) host IP address | `192.168.100.103` |
| 4 | `id.orig_p` | `port` | `int` (0–65535) | port number | `-` | Originating (source) port | `51524` |
| 5 | `id.resp_h` | `addr` | `string` (IPv4/IPv6) | — | `-` | Responding (destination) host IP address | `65.127.233.163` |
| 6 | `id.resp_p` | `port` | `int` (0–65535) | port number | `-` | Responding (destination) port | `23` |
| 7 | `proto` | `enum` | `string` (`tcp`/`udp`/`icmp`) | — | `-` | Transport-layer protocol | `tcp` |
| 8 | `service` | `string` | `string` (nullable) | — | `-` | Application protocol detected by Zeek (e.g., `http`, `dns`, `ssh`) | `-` |
| 9 | `duration` | `interval` | `float` (nullable, >= 0) | seconds | `-` | Total duration of the connection | `2.999051` |
| 10 | `orig_bytes` | `count` | `int` (nullable, >= 0) | bytes | `-` | Payload bytes sent by the originator | `0` |
| 11 | `resp_bytes` | `count` | `int` (nullable, >= 0) | bytes | `-` | Payload bytes sent by the responder | `0` |
| 12 | `conn_state` | `string` | `string` (Zeek enum) | — | `-` | Connection state summary (`S0`, `SF`, `REJ`, `RSTO`, `RSTR`, `S1`, `S2`, `S3`, `SH`, `SHR`, `RSTRH`, `RSTOS0`, `OTH`) | `S0` |
| 13 | `local_orig` | `bool` | `bool` (nullable) | — | `-` | Whether originator is in local network (`T`/`F`) | `-` |
| 14 | `local_resp` | `bool` | `bool` (nullable) | — | `-` | Whether responder is in local network (`T`/`F`) | `-` |
| 15 | `missed_bytes` | `count` | `int` (>= 0) | bytes | `-` | Number of content-gap bytes missed during capture | `0` |
| 16 | `history` | `string` | `string` (nullable) | — | `-` | Compact history of packet flags (uppercase = orig, lowercase = resp; e.g., `S` = SYN only) | `S` |
| 17 | `orig_pkts` | `count` | `int` (>= 0) | packets | `-` | Number of packets sent by the originator | `3` |
| 18 | `orig_ip_bytes` | `count` | `int` (>= 0) | bytes | `-` | Total IP-level bytes (headers + payload) sent by originator (`>= orig_bytes` when `orig_bytes` is present) | `180` |
| 19 | `resp_pkts` | `count` | `int` (>= 0) | packets | `-` | Number of packets sent by the responder | `0` |
| 20 | `resp_ip_bytes` | `count` | `int` (>= 0) | bytes | `-` | Total IP-level bytes (headers + payload) sent by responder | `0` |
| 21 | `tunnel_parents` | `set[string]` | `string` (nullable) | — | `-`, `(empty)` | Encapsulating tunnel connection UIDs (if tunneled) | `(empty)` |
| 22 | `label` | `string` | `string` (`benign`/`malicious`) | — | `-` | Binary ground-truth label added by Stratosphere Lab | `Malicious` |
| 23 | `detailed-label` | `string` | `string` (nullable) | — | `-` | Specific attack category (e.g., `PartOfAHorizontalPortScan`, `C&C`, `DDoS`, `Okiru`, `Attack`); `-` for benign flows | `PartOfAHorizontalPortScan` |

---

## 2. Critical Parsing Traps (Must Be Handled in Phase 2)

1. **Glued last 3 fields (space-separated inside a tab-separated file):**
   - Although `#separator \x09` declares tab separation (`\t`), the first 20 columns are separated by `\t`, while the 21st tab-delimited column glues `tunnel_parents`, `label`, and `detailed-label` together with **multiple spaces** (typically 3 spaces).
   - Example raw tail: `"(empty)   Malicious   PartOfAHorizontalPortScan"` or `"(empty)   Benign   -"`.
   - Naive `split("\t")` yields 21 columns instead of 23; the parser must split the 21st column on whitespace into 3 fields.
2. **Two different null markers (`-` and `(empty)`):**
   - Both `-` (`#unset_field`) and `(empty)` (`#empty_field`) represent missing/null values and must be normalized to `None`/`null`.
3. **Metadata comment lines (`#`):**
   - Files begin with `#separator`, `#set_separator`, `#empty_field`, `#unset_field`, `#path`, `#open`, `#fields`, `#types` and end with `#close ...`. The streaming parser must skip all lines starting with `#`.
4. **Numeric columns frequently contain `-`:**
   - `duration`, `orig_bytes`, and `resp_bytes` are very often `-` (especially for failed/unanswered `S0` scan connections). They must be parsed as nullable numeric types rather than crashing on `int("-")` or `float("-")`.
5. **Timestamp format (`ts`):**
   - `ts` is a Unix epoch floating-point number (seconds with microsecond precision) and must be parsed to UTC `datetime` while checking that it falls inside a valid capture range.
6. **Label case and spelling variants:**
   - Across the 23 captures, labels can show casing/spacing variations (e.g., `Benign`, `benign`, `Malicious`, `Malicious   C&C`, `PartOfAHorizontalPortScan`). Phase 2 must normalize binary labels to lowercase (`benign` / `malicious`), normalize detailed labels, and preserve the raw label for audit.
7. **Leakage columns for ML (Phase 6 reminder):**
   - `uid`, `ts`, `id.orig_h`, `id.resp_h`, `source_file`, and `scenario_id` must **never** be used as model features — they leak the capture identity rather than network behavior.
