# Dataset Provenance Note (Phase 1)

## 1. Raw Archive Metadata

- **Dataset:** IoT-23 (Stratosphere Laboratory, CTU University, Prague)
- **Archive Filename:** `iot_23_datasets_full.tar.gz`
- **Source Link:** Google Drive shared folder (`https://drive.google.com/drive/folders/1Bh44G7jw6ooyUqNp8YfNsFj067uQk0AB`)
- **Size (Human-readable):** `21G` (20.03 GiB)
- **Size (Exact bytes):** `21510801277` bytes
- **SHA-256 Checksum:** `ced07fb52b0fdeef9b44c65682490f67c1b1477c92feefbc80c44a2062351f35`
- **Verified on:** 2026-12-09 (via `sha256sum` in Google Colab)

## 2. Raw Format Verification (Point A — No Preprocessed Kaggle CSV)

- [x] Verified `#` Zeek metadata headers (`#separator \x09`, `#set_separator ,`, `#empty_field (empty)`, `#unset_field -`, `#path conn`, `#open`, `#fields`, `#types`)
- [x] Verified tab-separated columns (`\t`) and `-` / `(empty)` missing markers
- [x] Verified Zeek column names (`ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `local_orig`, `local_resp`, `missed_bytes`, `history`, `orig_pkts`, `orig_ip_bytes`, `resp_pkts`, `resp_ip_bytes`, `tunnel_parents   label   detailed-label`)
- [x] Confirmed key parsing trap: the last 3 logical fields (`tunnel_parents`, `label`, `detailed-label`) are glued into the 21st tab-separated column using spaces (e.g., `(empty)   Malicious   PartOfAHorizontalPortScan` and `(empty)   Benign   -`)
- [ ] Screenshot of raw header saved in `docs/`
- [ ] Written confirmation requested from Pr. Salmi

### Sample Raw Header & First Data Row (`CTU-IoT-Malware-Capture-1-1/bro/conn.log.labeled`)

```text
#separator \x09
#set_separator	,
#empty_field	(empty)
#unset_field	-
#path	conn
#open	2018-05-21-21-03-43
#fields	ts	uid	id.orig_h	id.orig_p	id.resp_h	id.resp_p	proto	service	duration	orig_bytes	resp_bytes	conn_state	local_orig	local_resp	missed_bytes	history	orig_pkts	orig_ip_bytes	resp_pkts	resp_ip_bytes	tunnel_parents   label   detailed-label
#types	time	string	addr	port	addr	port	enum	string	interval	count	count	string	bool	bool	count	string	count	count	count	count	set[string]   string   string
1525879831.015811	CUmrqr4svHuSXJy5z7	192.168.100.103	51524	65.127.233.163	23	tcp	-	2.999051	0	0	S0	-	-	0	S	3	180	0	0	(empty)   Malicious   PartOfAHorizontalPortScan
```

## 3. Archive Structure Summary (Point B — 8 GB vs 20 GB Check)

Single-pass streaming scan of `iot_23_datasets_full.tar.gz` (20.03 GiB compressed) revealed **105.77 GB total uncompressed**:

| File Type | File Count | Uncompressed Size | Notes |
| --- | ---: | ---: | --- |
| `conn.log.labeled` | 23 | 43.83 GB | All 20 malware captures + all 3 benign honeypot captures |
| `.pcap` / `.pcapng` | 39 | 61.94 GB | Raw packet captures (not used by flow pipeline) |
| `other` | 22 | 0.00 GB | Small metadata/README files |

### Key Point B Conclusion
The 20.03 GB "full" package differs from the ~8.7 GB "light" package primarily because it bundles **61.94 GB of raw `.pcap` files** alongside the exact same 23 `conn.log.labeled` flow captures. Therefore, in **Phase 7**, scaling comparison will follow the checklist fallback strategy: comparing controlled subsets (`10% / 25% / 50% / 100%`) using the exact same pipeline and test set.

### Development Sample Extracted (`data/sample/`)
5 real captures totaling **1,030 flows** (**611 Benign**, **419 Malicious**) with original `#` Zeek headers preserved:

- `CTU-IoT-Malware-Capture-1-1__conn.log.labeled`: 250 rows (Benign=81, Malicious=169)
- `CTU-IoT-Malware-Capture-17-1__conn.log.labeled`: 250 rows (Benign=0, Malicious=250)
- `CTU-Honeypot-Capture-7-1__conn.log.labeled`: 130 rows (Benign=130, Malicious=0)
- `CTU-Honeypot-Capture-5-1__conn.log.labeled`: 200 rows (Benign=200, Malicious=0)
- `CTU-Honeypot-Capture-4-1__conn.log.labeled`: 200 rows (Benign=200, Malicious=0)
