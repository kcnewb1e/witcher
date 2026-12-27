# Android Dropper Unpacking & C2 Recovery Playbook

Reusable, zero-execution static methodology derived from cracking three distinct real-world Android dropper families inside Witcher (without needing an Android emulator).

## 1. Universal 7-Step Static Methodology

1. **Inventory & Anti-Analysis Detection (read-only `zipfile`)**
   - Identify `AndroidManifest.xml`, `classes*.dex`, `resources.arsc`, `assets/*`, `res/drawable/*`, `lib/*/*.so`, and `META-INF/*.RSA`.
   - Flag fake ZIP encryption (`flag_bits & 1`), spoofed paths (`res/layout/.../*.class`, `xml/ .png`), and **padded AXML ZIP bombs** (`AndroidManifest.xml` reporting >10 MB uncompressed -> always stream-read in 2 MB chunks, never `.read()` into RAM at once).
2. **Certificate & Masquerade Check (`openssl pkcs7 -inform DER -print_certs -noout`)**
   - Compare certificate filename (e.g. `ICICI.RSA`, `VIDA-KEY.RSA`) against X.509 `subject`/`issuer`. Self-signed mismatches indicate brand masquerading (`T1036.005`).
3. **DEX `string_ids` Table Extraction (ULEB128 MUTF-8)**
   - Parse exact `string_ids` on decompressed DEX bytes (never raw compressed ZIP bytes).
   - Extract: crypto APIs (`Cipher`, `SecretKeySpec`, `GCMParameterSpec`, `InMemoryDexClassLoader`), 24-48 char salts/keys (`BUILD_SALT`), Play Protect bypass methods (`applyInstallerUidSpoof`, `nukeVerifierCache`), fake Play Store lures, and anti-emulator checks.
4. **Stub Decompilation (`jadx --no-res` in temp dir, read-only)**
   - Whenever any `classes*.dex` is `<= 2 MB` and high-entropy assets/resources remain locked, run `jadx --no-res` (timeout 20s, auto-delete temp dir).
   - Locate entry loader (`attachBaseContext`, `AppComponentFactory`, `getAssets().open(...)`, `ZipFile`).
5. **Multi-Stage Asset & Steganography Carving**
   - Do NOT assume the largest asset is the first stage opened: check which asset `attachBaseContext` loads first (often a small 20-60 KB secondary DEX stub that holds the decryptor for the multi-MB payload).
   - Check PNG files in `res/drawable/*` for **trailing encrypted bytes appended past `IEND`** (use `rfind(b"IEND") + 8` when chunk headers are intentionally malformed).
6. **Generic String Obfuscation Recovery (StringFog Pattern)**
   - After decompiling the final RAT/stealer DEX files, scan for **two-array repeating XOR decoders** (`fn(new byte[]{...}, new byte[]{...})`) such as `StringFog` (`m70.m7709a`).
   - Mass-decode all call sites in Python to recover hidden `ws://`, `wss://`, `http://`, `https://`, raw IPv4 C2 servers, Telegram bot tokens, Firebase URLs, SMS/call forwarders, and lockscreen target IDs.
7. **Evidence Anchoring & Cleanup**
   - Defang every recovered URL/IP (`hxxp://`, `ws://195[.]160[.]221[.]203:8080/`).
   - Record exact class/line provenance for each C2 indicator.
   - Always delete temporary decompilation directories immediately after extracting evidence.

## 2. Case Studies Cracked with This Playbook

| Case | Stage-1 Wrapper | Intermediate Stage(s) | Final Recovered C2 & Capabilities |
|---|---|---|---|
| `ART-1275A2E5` (`9d4b335c...apk`) | `AES-256-CTR/NoPadding`, `key = SHA-256(BUILD_SALT)`, `iv = key[:16]`, cipher name XOR `0x71` | `assets/analytics.cache` (`11.35 MB`) -> 621-entry Stage-2 APK (`NxtGen mParivahan`) | `hxxps://api[.]purplepink[.]app`, `wss://api[.]purplepink[.]app/ws/tunnel/device-b`, `143[.]246[.]203[.]107`, embedded `libhev-socks5-server.so`, `assets/config.json` admin token, UPI/GPay phishing kit |
| `ART-B4D59354` (`b763f2ac...apk`) | `CRLX v1 -> SVLT v2` double repeating XOR using `vault_payload_key` hidden at offset `2,983,572` inside a `56.8 MB` padded `AndroidManifest.xml` | `assets/ppdyubwe.zip` (`4.63 MB`) -> Vault ZIP + `vault-config.json` + `payload/o8f0w.apk` (`5.84 MB`) | Dead-drop resolver `hxxps://raw[.]githubusercontent[.]com/shivanisharma35745/ondevmdponhdvfg/refs/heads/main/vgfderobnhgfr[.]json`, `firebaseio[.]com`, fake Google Play upgrade kit (`vpn.mode: global`, `install.spoofStore: true`) |
| `ART-9895D4EA` (`8ab6f689...apk`) | 5-layer `eydga.java`: `AES-256-GCM` -> Fisher-Yates LCG unpermute -> nibble swap -> SHA-256 keystream XOR -> `HKDF-SHA256` + `AES-256-GCM` + `zlib` | Stage-2 `assets/350e88d7.idx` (`60 KB` DEX, `jflu.java`) -> Stage-3 `assets/nvcgehin` (`4.37 MB` APK, `Owsnm.java`) -> PNG-after-`IEND` trailer inside `res/drawable/ovcgdjp.png` (`AES-256-GCM` + LCG XOR `a=1664525, c=1013904223` + 5 zlib DEX files) -> **`StringFog` (`m70.m7709a`)** | Primary C2: **`ws://195[.]160[.]221[.]203:8080/`** (`C0508w.java:1556`, `AbstractC1371sc.java:428`), victim IP checks (`checkip[.]amazonaws[.]com`, `api[.]ipify[.]org`, `icanhazip[.]com`, `ifconfig[.]me/ip`), local proxy server, SMS/call stealer (`READ_SMS`, `SEND_SMS`, `READ_CALL_LOG`), Alipay/Vivo/MIUI PIN stealers, browser URL watchers |

## 3. Recommended Witcher Pipeline Upgrades (Generalized, Non-Case-Specific)

1. **Generic `StringFog` / Two-Array XOR Decoder**: Run regex scanner over `jadx` output for `method(new byte[]{...}, new byte[]{...})` and auto-decode strings into URL/IP/bot extraction.
2. **PNG Trailer (`IEND`) Carver**: Scan `res/drawable/*.png` in APKs for bytes past `rfind(b"IEND") + 8` and surface them as high-priority unpack candidates in `unpack_engine.py`.
3. **Recursive `jadx` Stage Loop**: Allow bounded (depth `<= 3`) `jadx --no-res` + string extraction across any newly decrypted secondary DEX/APK.
4. **WebSocket URL Capture**: Extend `_URL_RE` in `backend/engine/artifact_analyzer.py` from `https?://` to `(?:https?|wss?)://` so `ws://` and `wss://` C2 endpoints always appear in `embedded_urls` and reports.
5. **Honest Blind-Spot Banner**: When an APK has an undecrypted high-entropy asset or un-decompiled secondary DEX, explicitly surface `encrypted_asset_payload` inside the Network Indicators panel instead of showing an empty "0 indicators" state.
