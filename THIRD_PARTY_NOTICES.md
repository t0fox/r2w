# R2W Desktop

Copyright (c) 2026 t0fox. GNU AGPL version 3 only, see LICENSE.

Originally derived from https://github.com/t0fox/r2o/tree/8f26f4749e622b2385fca4b9c66fca4da0abee76
on 2026-12-12. The r2o-core and tg-ws-proxy-rs dependencies now use upstream
commit 4ec4003021680dc908f7f8697009008b5b6adbd2. Desktop adaptations
are in engine/src, service/src and desktop/ui. The full upstream notices are at
https://github.com/t0fox/r2o/blob/8f26f4749e622b2385fca4b9c66fca4da0abee76/THIRD_PARTY_NOTICES.md.

- The registrable domain classifier is adapted from r2o-controller/src/domain.rs.
  The Mozilla Public Suffix List snapshot in engine/src/psl_rules.txt is reproduced
  from r2o-controller/data/psl_rules.txt under MPL 2.0. See docs/public-suffix-list.txt
  and https://publicsuffix.org/list/. The source accompanies each release.
- Meta Protector uses router/files/meta-ranges.txt from the pinned R2O revision,
  reproduced as engine/src/meta-ranges.txt. Manual checks reuse META_HOSTS
  from crates/r2o-telegram/src/meta_edge.rs. The two AS32934 IPv6 ranges
  are from https://github.com/ipverse/as-ip-blocks/blob/master/as/32934/ipv6-aggregated.txt
  (ipverse, CC0, retrieved 2026-12-12). Windows voice handling adapts
  crates/r2o-controller/src/voice_discovery.rs and the r2o-core STUN parser
  under the same AGPL-3.0-only terms.
- r2o-core, protocol parsers, plan compiler, executor, wire helpers, test inputs
  and panel assets, AGPL-3.0-only. The earlier MIT notice and Necronicle MIT
  notice for adapted traffic components accompany the distribution.
- Client verification and scoped Discovery adapt r2o-datapath/src/client_tls.rs
  and r2o-controller/src/{discovery,discovery/outcomes,catalog}. The desktop
  implementation has its own file format and subset of operations.
- The panel uses R2O's favicon, Manrope and Unbounded fonts, palette and
  font declarations. Font copyright and SIL OFL in OFL-manrope.txt and
  OFL-unbounded.txt. The app icon is rasterized from that favicon.
- The public Ed25519 key comes from crates/r2o-manager/release-public.pem.
- R2O's vendor/tg-ws-proxy-rs 2.8.2, valnesfjord, upstream commit
  02a82961a4588882f8604f50df781e5918997c32. MIT, see tg-ws-proxy-MIT.txt.
- WinDivert 2.2.2-A, Basil, unmodified x64 DLL and driver under LGPLv3.
  See WinDivert-LICENSE.txt and https://github.com/basil00/WinDivert/tree/v2.2.2
  for corresponding sources. The DLL is loaded dynamically and may be replaced
  with a compatible build. The kernel driver must satisfy Windows signing policy.
- Microsoft Edge WebView2 Evergreen bootstrapper is distributed under Microsoft's
  terms. The WebView2 Runtime is managed separately by Microsoft.
- Tauri and dependencies retain their respective licenses. See Cargo.lock for
  versions and upstream source identifiers.

Corresponding desktop source https://github.com/t0fox/r2w . When distributing
binaries outside the development team, provide the matching source to recipients.

Release workflow, release note validation, changelog, retention helpers and
associated tests adapted from t0fox/r2o, GNU AGPL v3 only, as of
https://github.com/t0fox/r2o/tree/0306f634862ad758a7191d7a0c95fc40a501a5ea
on 2026-12-12. Windows version stamping, artifact format and download site
integration are maintained here.

The Windows panel reuses markup, SVG sprites, meta-marks.png, styles and
adapted panel-motion.js and panel.js catalog views (desktop/ui/catalog.js) from crates/r2o-panel/assets at 8f26f4749e622b2385fca4b9c66fca4da0abee76
(unchanged in upstream main 4929866f923755d27ae96102df176c0378e4ecf9),
GNU AGPL-3.0-only. Windows IPC, responsive layout and views maintained here.
IBM Plex Mono is included under SIL OFL, see OFL-plexmono.txt.
gsap.js is unmodified GreenSock GSAP 3.15.0, copyright GreenSock, Inc.,
with the original notice and standard license https://gsap.com/standard-license.

The RTP header parser and sequence tracker in engine/src/path/rtp.rs and
the CPU graph in desktop/ui/cpu-history.js use R2O 15bcf86e7e0cf4c0e1f62b9238f22c3bc28e01e1
(crates/r2o-datapath/src/r2o_voice.rs and crates/r2o-panel/assets/panel.js,
panel.css, index.html). AGPL-3.0-only. The Windows adapter supplies process
measurements and flow identity.

R2W's bounded history in engine/src/learning.rs incorporates record_cost,
blend_cost, fresh and evidence_rank from crates/r2o-controller/src/discovery/outcomes.rs
at the R2O revision above (t0fox, AGPL-3.0-only). The Telegram DC check in
service/src/tg_check.rs adapts crates/r2o-telegram/src/dc_discovery.rs and
diagnostics.rs for the Windows SOCKS listener using tg-ws-proxy-rs.
service/src/telegram/ adapts R2O's MTProto response observer, fixtures
and ws_client.rs domain selection at the same revision (AGPL-3.0-only).
