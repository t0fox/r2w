# R2W Desktop

Copyright (c) 2026 t0fox. GNU AGPL version 3 only, see LICENSE.

Originally derived from https://github.com/t0fox/r2o/tree/8f26f4749e622b2385fca4b9c66fca4da0abee76
on 2026-12-12. The r2o-core and tg-ws-proxy-rs dependencies now use upstream
commit af00613a41c21dc8fcad30deb5d4d78cc0955945. Desktop adaptations
are in engine/src, service/src and desktop/slint and desktop/src. The full upstream notices are at
https://github.com/t0fox/r2o/blob/8f26f4749e622b2385fca4b9c66fca4da0abee76/THIRD_PARTY_NOTICES.md.

- TCP order synthesis, probe scheduling and HTTP/3 verification adapt
  r2o-controller/src/{tcp_order,raw_probe,raw_discovery,r2o_quic_http3}.rs at
  af00613a41c21dc8fcad30deb5d4d78cc0955945 under AGPL-3.0-only. The Windows
  adapter uses the OS TCP stack and WinDivert. HTTP/3 uses crates.io releases
  of quinn 0.11.12, h3 0.0.8 and h3-quinn 0.0.10 (see Cargo.lock).
- The video cluster ranking, domain exclusions and storage, Telegram media
  routing, response handling, diagnostic summaries and panel layout draw on
  r2o-controller, r2o-core, r2o-datapath, r2o-telegram and r2o-panel at
  af00613a41c21dc8fcad30deb5d4d78cc0955945 (AGPL-3.0-only). The existing
  Meta icon atlas in PNG has the same decoded pixels as the upstream WebP.
- Box assignment, fingerprints and volume verification reuse r2o-controller/src/
  {catalog,discovery,r2o_volume}. Domain observations, voting, exclusions and
  tests in engine/src/domain_state come from r2o-controller/src/{groups,catalog}
  at 8c91218308303ba90f3b69a96021c8da7df44b93 (AGPL-3.0-only). Media HTTP/2, buffer accounting, recovery
  and tests are adapted from r2o-telegram/src/{cf_h2,bridge,memory_budget,
  routing,upstream} under AGPL-3.0-only. Windows retains the system resolver.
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
- The TLS follow-up scheduler adapts R2oDiscoveryQueue and R2oAdaptiveLimit
  from crates/r2o-controller/src/{main,r2o_resource_limit}.rs at R2O revision
  8c91218308303ba90f3b69a96021c8da7df44b93 under AGPL-3.0-only.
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
- Slint 1.19.1, SixtyFPS GmbH and contributors, distributed here under GPL-3.0-only.
  See docs/slint-GPL-3.0-only.txt and https://github.com/slint-ui/slint/tree/v1.19.1 .
  The Windows application retains its AGPL-3.0-only license. Dependencies and
  source identifiers are recorded in Cargo.lock.

Corresponding desktop source https://github.com/t0fox/r2w . When distributing
binaries outside the development team, provide the matching source to recipients.

Release workflow, release note validation, changelog, retention helpers and
associated tests adapted from t0fox/r2o, GNU AGPL v3 only, as of
https://github.com/t0fox/r2o/tree/0306f634862ad758a7191d7a0c95fc40a501a5ea
on 2026-12-12. Windows version stamping, artifact format and download site
integration are maintained here.

The native Slint panel is adapted from the R2O design, palette, symbols,
favicon.svg, meta-marks.png, fonts and dashboard motion at
https://github.com/t0fox/r2o/tree/8c91218308303ba90f3b69a96021c8da7df44b93/crates/r2o-panel/assets
(AGPL-3.0-only). No web scripts are shipped. Manrope, IBM Plex Mono and Unbounded
are supplied as merged and renamed static variants (R2W Sans, R2W Mono, R2W Display).
See desktop/slint/assets/OFL-*.txt for copyright and SIL Open Font License terms
and qa/slint_assets.py for the conversion.

The RTP header parser and sequence tracker in engine/src/path/rtp.rs use R2O
15bcf86e7e0cf4c0e1f62b9238f22c3bc28e01e1 (crates/r2o-datapath/src/r2o_voice.rs,
AGPL-3.0-only). The Windows adapter supplies flow identity.

R2W's bounded history in engine/src/learning.rs incorporates record_cost,
blend_cost, fresh and evidence_rank from crates/r2o-controller/src/discovery/outcomes.rs
at the R2O revision above (t0fox, AGPL-3.0-only). The Telegram DC check in
service/src/tg_check.rs adapts crates/r2o-telegram/src/dc_discovery.rs and
diagnostics.rs for the Windows SOCKS listener using tg-ws-proxy-rs.
service/src/telegram/ adapts R2O's MTProto response observer, fixtures
and ws_client.rs domain selection at the same revision (AGPL-3.0-only).

Discovery motion, RSS arcs, CPU plots and the Telegram flow diagram follow
panel-motion.js, panel.js, panel.css and telegram-flow-prototype.js published by
t0fox under AGPL-3.0-only at
https://github.com/t0fox/r2o/tree/e34cb8a76cf6de5705290c1a672f4310aa3f286e/crates/r2o-panel/assets .
The Windows implementation uses native Slint components and Rust rendering.

### tiny-skia 0.12.0

https://github.com/linebender/tiny-skia

Copyright (c) 2011 Google Inc. All rights reserved.
Copyright (c) 2020 Yevhenii Reizner All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

  * Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.

  * Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in
    the documentation and/or other materials provided with the
    distribution.

  * Neither the name of the copyright holder nor the names of its
    contributors may be used to endorse or promote products derived
    from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
