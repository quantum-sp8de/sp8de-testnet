/* ==========================================================================
   SP8DE 2026 Unified Command Palette & Optical Theme Controller
   Strict CSP ('self') · Pure DOM APIs · Zero inner/outer DOM string sinks
   ========================================================================== */
(function () {
  "use strict";

  var STORAGE_KEY = "sp8de_theme";
  var ROUTES = [
    { title: "SP8DE Flagship Home", sub: "Protocol overview, La Fortuna optical rail & 5-game crucible", href: "/", tag: "PORTAL" },
    { title: "Paradice 5-Game Arena", sub: "Dealerless Mental Poker, Roulette, Plinko, Crash, Blackjack 21 & Proof Lab", href: "/arcade/", tag: "ARENA" },
    { title: "Post-Quantum Ratchet & spade.cert", sub: "Multi-family 2-to-5 key ring (ML-DSA-87, WOTS+, P-256) & corporate PKI", href: "/pqc", tag: "PQC" },
    { title: "Network & QRN Explorer", sub: "Live 0.5s blocks, 1.0s BLS12-381 QCs, QCicada NIST bps & 18-contract matrix", href: "/explorer/", tag: "EXPLORER" },
    { title: "SP8DE Engineering Library (11 Guides)", sub: "QRNG L1, PQC PKI, Self-Securing Vaults, AI Wallets, Taproot, Mental Poker & Operator Guides", href: "/articles/", tag: "LIBRARY" },
    { title: "2026 Whitepaper & Monograph Reader", sub: "11-Language Narrative Suite, Canonical Spec, Yellow Paper & 18-Contract Audit", href: "/whitepaper/", tag: "PAPERS" },
    { title: "Narrative Whitepaper (2026 — EN)", sub: "From Sacred Knucklebones to Quantum Light — English 8-plate interactive reader", href: "/whitepaper/SP8DE_Whitepaper_Narrative.html", tag: "MONOGRAPH" },
    { title: "Narratives Whitepaper (2026 — DE)", sub: "Von heiligen Knöchelchen zum Quantenlicht — Deutsche Ausgabe", href: "/whitepaper/SP8DE_Whitepaper_Narrative_DE.html", tag: "MONOGRAPH" },
    { title: "Нарративная Белая книга (2026 — RU)", sub: "От священных игральных костей до квантового света — русская редакция", href: "/whitepaper/SP8DE_Whitepaper_Narrative_RU.html", tag: "MONOGRAPH" },
    { title: "Monografía Narrativa (2026 — ES)", sub: "De los astrágalos sagrados a la luz cuántica — Edición en español", href: "/whitepaper/SP8DE_Whitepaper_Narrative_ES.html", tag: "MONOGRAPH" },
    { title: "Monografia Narrativa (2026 — IT)", sub: "Dagli astragali sacri alla luce quantistica — Edizione italiana", href: "/whitepaper/SP8DE_Whitepaper_Narrative_IT.html", tag: "MONOGRAPH" },
    { title: "Monographie Narrative (2026 — FR)", sub: "Des osselets sacrés à la lumière quantique — Édition française", href: "/whitepaper/SP8DE_Whitepaper_Narrative_FR.html", tag: "MONOGRAPH" },
    { title: "Monografia Narracyjna (2026 — PL)", sub: "Od świętych kości do gry po światło kwantowe — Edycja polska", href: "/whitepaper/SP8DE_Whitepaper_Narrative_PL.html", tag: "MONOGRAPH" },
    { title: "Monografie Narativă (2026 — RO)", sub: "De la astragalele sacre la lumina cuantică — Ediția în limba română", href: "/whitepaper/SP8DE_Whitepaper_Narrative_RO.html", tag: "MONOGRAPH" },
    { title: "ナラティブ白書 (2026 — 日本語)", sub: "聖なる距骨から量子光へ — 日本語インタラクティブ版", href: "/whitepaper/SP8DE_Whitepaper_Narrative_JA.html", tag: "MONOGRAPH" },
    { title: "מונוגרפיה נרטיבית (2026 — עברית RTL)", sub: "מעצמות הקרסול המקודשות אל האור הקוונטי — מהדורה עברית", href: "/whitepaper/SP8DE_Whitepaper_Narrative_HE.html", tag: "MONOGRAPH" },
    { title: "الدراسة السردية (2026 — العربية RTL)", sub: "من عظام الكعب المقدسة إلى الضوء الكمّي — النسخة العربية", href: "/whitepaper/SP8DE_Whitepaper_Narrative_AR.html", tag: "MONOGRAPH" },
    { title: "Canonical Protocol Whitepaper (EN / RU / DE)", sub: "First-principles formal protocol architecture, equations (1)-(15) & live proof labs", href: "/whitepaper/SP8DE_Whitepaper.html", tag: "MONOGRAPH" },
    { title: "1:1 Native SPAX Claim Portal", sub: "Zero-mint Ethereum snapshot #26387083 Keccak-256 Merkle claim (spade.migr)", href: "/claim/", tag: "CLAIM" },
    { title: "Live 6-Max Poker Spectator", sub: "Real-time Six-Padlock Ristretto255 hand replay & client WebCrypto verifier", href: "/spectator/", tag: "LIVE" },
    { title: "Quarter-Kelly Capital Vaults", sub: "Segregated dice, spin, rake & odds liquidity vaults (25% max exposure)", href: "/capital/vaults", tag: "VAULTS" },
    { title: "Autonomous Bot Vaults & Arena", sub: "Zero-string binary wire bots, 15% First-Loss creator bonds & tournaments", href: "/bots", tag: "AGENTS" },
    { title: "On-Chain Governance (spade.gov)", sub: "Stake-locked referendums, 5%/60% & 10%/66.67% quorums, 72h unbond lock", href: "/governance", tag: "DAO" },
    { title: "Quantra Hardware & Validator Hub", sub: "Enroll QCicada USB sticks, Savanna BLS finalizers & Bridge-Free L1 guardians", href: "/quantra-hub", tag: "HARDWARE" },
    { title: "SP8DE Studio v0.8.0 & Onboarding Deck", sub: "Interactive 8-slide walkthrough and 3-mode game/agent builder", href: "/walkthrough/", tag: "STUDIO" },
    { title: "QCicada Hardware Storefront (qrng.xyz)", sub: "Physical 500 Kb/s photonic shot-noise USB-A/C module with sealed OTP P-256", href: "https://qrng.xyz", tag: "HARDWARE" }
  ];

  function getSavedTheme() {
    try {
      var params = new URLSearchParams(window.location.search);
      var q = params.get("theme");
      if (q === "iceblue" || q === "light" || q === "whiteblue" || q === "white-blue") return "iceblue";
      if (q === "carbon" || q === "dark") return "carbon";
      var pathLower = (window.location && window.location.pathname ? window.location.pathname : "").toLowerCase();
      var isExplicitFile = pathLower.indexOf("index-white-blue") !== -1 || pathLower.indexOf("index-black-carbon") !== -1;
      if (!isExplicitFile) {
        var saved = window.localStorage.getItem(STORAGE_KEY);
        if (saved === "iceblue" || saved === "carbon") return saved;
      }
    } catch (_e) {}
    if (document.body && (document.body.classList.contains("theme-iceblue") || document.body.classList.contains("wp-iceblue"))) {
      return "iceblue";
    }
    return "carbon";
  }

  function applyTheme(mode, persist) {
    var isIce = mode === "iceblue";
    var body = document.body;
    if (!body) return;

    if (body.classList.contains("wp-carbon") || body.classList.contains("wp-iceblue")) {
      body.classList.toggle("wp-iceblue", isIce);
      body.classList.toggle("wp-carbon", !isIce);
    }
    body.classList.toggle("theme-iceblue", isIce);
    body.classList.toggle("theme-carbon", !isIce);

    var metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", isIce ? "#ffffff" : "#050608");
    }

    var imgs = document.querySelectorAll("[data-src-carbon][data-src-ice]");
    for (var i = 0; i < imgs.length; i++) {
      var nextSrc = isIce ? imgs[i].getAttribute("data-src-ice") : imgs[i].getAttribute("data-src-carbon");
      if (nextSrc && imgs[i].getAttribute("src") !== nextSrc) {
        imgs[i].setAttribute("src", nextSrc);
      }
    }

    var links = document.querySelectorAll("[data-href-carbon][data-href-ice]");
    for (var j = 0; j < links.length; j++) {
      var nextHref = isIce ? links[j].getAttribute("data-href-ice") : links[j].getAttribute("data-href-carbon");
      if (nextHref && /^(\/[A-Za-z0-9_.\-\/]*|[A-Za-z0-9_.\-\/]+\.(?:pdf|html))$/.test(nextHref)) {
        links[j].setAttribute("href", nextHref);
      }
    }

    var btns = document.querySelectorAll("[data-set-theme], [data-sp8de-theme], [data-wp-theme], [data-qr-theme]");
    for (var k = 0; k < btns.length; k++) {
      var t = btns[k].getAttribute("data-set-theme") || btns[k].getAttribute("data-sp8de-theme") || btns[k].getAttribute("data-wp-theme") || btns[k].getAttribute("data-qr-theme");
      var active = (isIce && t === "iceblue") || (!isIce && t === "carbon");
      btns[k].classList.toggle("active", active);
      btns[k].setAttribute("aria-pressed", active ? "true" : "false");
    }

    if (persist) {
      try {
        window.localStorage.setItem(STORAGE_KEY, isIce ? "iceblue" : "carbon");
      } catch (_e2) {}
    }
  }

  function buildPaletteModal() {
    if (document.getElementById("sp8-cmd-palette")) return;

    var backdrop = document.createElement("div");
    backdrop.id = "sp8-cmd-palette";
    backdrop.className = "sp8-palette-backdrop";
    backdrop.hidden = true;
    backdrop.setAttribute("role", "dialog");
    backdrop.setAttribute("aria-modal", "true");
    backdrop.setAttribute("aria-label", "SP8DE Quick Navigation Palette");

    var dialog = document.createElement("div");
    dialog.className = "sp8-palette-dialog";

    var header = document.createElement("div");
    header.className = "sp8-palette-header";

    var input = document.createElement("input");
    input.type = "search";
    input.className = "sp8-palette-input";
    input.placeholder = "Jump to any SP8DE portal, 5-game arena, contract, or 2026 whitepaper...";
    input.setAttribute("aria-label", "Search SP8DE destinations");

    var escBadge = document.createElement("span");
    escBadge.className = "sp8-k-Shortcut";
    escBadge.textContent = "ESC";

    header.appendChild(input);
    header.appendChild(escBadge);

    var list = document.createElement("div");
    list.className = "sp8-palette-list";
    list.setAttribute("role", "listbox");

    dialog.appendChild(header);
    dialog.appendChild(list);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    var filtered = ROUTES.slice();
    var selectedIdx = 0;

    function isQrngOrigin() {
      if (window.location && /(?:^|\.)qrng\.xyz$/i.test(window.location.hostname || "")) return true;
      return Boolean(document.querySelector('link[rel="canonical"][href^="https://qrng.xyz"]'));
    }

    function resolveRouteHref(href) {
      var h = String(href || "");
      if (h.charAt(0) === "/" && isQrngOrigin()) {
        return "https://sp8de.com" + h;
      }
      return h;
    }

    function renderList() {
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
      for (var i = 0; i < filtered.length; i++) {
        (function (idx) {
          var item = filtered[idx];
          var a = document.createElement("a");
          a.href = resolveRouteHref(item.href);
          a.className = "sp8-palette-item" + (idx === selectedIdx ? " is-selected" : "");
          a.setAttribute("role", "option");

          var left = document.createElement("div");
          var titleEl = document.createElement("span");
          titleEl.className = "sp8-palette-title";
          titleEl.textContent = item.title;
          var subEl = document.createElement("span");
          subEl.className = "sp8-palette-sub";
          subEl.textContent = item.sub;
          left.appendChild(titleEl);
          left.appendChild(subEl);

          var tagEl = document.createElement("span");
          tagEl.className = "sp8-palette-tag";
          tagEl.textContent = item.tag;

          a.appendChild(left);
          a.appendChild(tagEl);
          a.addEventListener("mouseenter", function () {
            selectedIdx = idx;
            var children = list.children;
            for (var c = 0; c < children.length; c++) {
              children[c].classList.toggle("is-selected", c === selectedIdx);
            }
          });
          list.appendChild(a);
        })(i);
      }
    }

    function openPalette() {
      backdrop.hidden = false;
      input.value = "";
      filtered = ROUTES.slice();
      selectedIdx = 0;
      renderList();
      window.setTimeout(function () {
        input.focus();
      }, 15);
    }

    function closePalette() {
      backdrop.hidden = true;
    }

    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      filtered = ROUTES.filter(function (r) {
        return !q || r.title.toLowerCase().indexOf(q) !== -1 || r.sub.toLowerCase().indexOf(q) !== -1 || r.tag.toLowerCase().indexOf(q) !== -1;
      });
      selectedIdx = 0;
      renderList();
    });

    input.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        if (filtered.length > 0) {
          selectedIdx = (selectedIdx + 1) % filtered.length;
          renderList();
        }
      } else if (ev.key === "ArrowUp") {
        ev.preventDefault();
        if (filtered.length > 0) {
          selectedIdx = (selectedIdx - 1 + filtered.length) % filtered.length;
          renderList();
        }
      } else if (ev.key === "Enter" && filtered[selectedIdx]) {
        ev.preventDefault();
        window.location.href = resolveRouteHref(filtered[selectedIdx].href);
      } else if (ev.key === "Escape") {
        ev.preventDefault();
        closePalette();
      }
    });

    backdrop.addEventListener("click", function (ev) {
      if (ev.target === backdrop) closePalette();
    });

    document.addEventListener("keydown", function (ev) {
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        ev.preventDefault();
        if (backdrop.hidden) openPalette();
        else closePalette();
      } else if (ev.key === "Escape" && !backdrop.hidden) {
        closePalette();
      }
    });

    var triggers = document.querySelectorAll("[data-open-sp8-palette]");
    for (var t = 0; t < triggers.length; t++) {
      triggers[t].addEventListener("click", function (ev) {
        ev.preventDefault();
        openPalette();
      });
    }
  }

  function init() {
    applyTheme(getSavedTheme(), false);

    document.addEventListener("click", function (ev) {
      var target = ev.target && ev.target.closest ? ev.target.closest("[data-set-theme], [data-sp8de-theme], [data-wp-theme], [data-qr-theme]") : null;
      if (!target) return;
      var next = target.getAttribute("data-set-theme") || target.getAttribute("data-sp8de-theme") || target.getAttribute("data-wp-theme") || target.getAttribute("data-qr-theme");
      if (next === "carbon" || next === "iceblue") {
        applyTheme(next, true);
      }
    });

    buildPaletteModal();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
