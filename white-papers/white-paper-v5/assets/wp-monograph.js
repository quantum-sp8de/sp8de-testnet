/* ==========================================================================
   SP8DE 2026 Interactive Monograph Controller & Live Proof Micro-Labs
   Strict CSP ('self') · Zero inner/outer DOM string sinks · Exact Integer Math
   ========================================================================== */
(function () {
  "use strict";

  var TWO_POW_32 = 4294967296;

  function applyTheme(mode, persist) {
    var next = mode === "iceblue" ? "iceblue" : "carbon";
    document.documentElement.classList.toggle("wp-iceblue", next === "iceblue");
    document.documentElement.classList.toggle("wp-carbon", next === "carbon");
    document.body.classList.toggle("wp-iceblue", next === "iceblue");
    document.body.classList.toggle("wp-carbon", next === "carbon");

    var imgs = document.querySelectorAll("[data-src-carbon][data-src-ice]");
    for (var i = 0; i < imgs.length; i++) {
      var targetSrc = next === "iceblue" ? imgs[i].getAttribute("data-src-ice") : imgs[i].getAttribute("data-src-carbon");
      if (targetSrc) imgs[i].setAttribute("src", targetSrc);
    }

    var btns = document.querySelectorAll("[data-wp-theme]");
    for (var b = 0; b < btns.length; b++) {
      btns[b].classList.toggle("active", btns[b].getAttribute("data-wp-theme") === next);
    }

    if (persist) {
      try {
        window.localStorage.setItem("sp8de_theme", next);
        window.localStorage.setItem("sp8de_wp_v53_theme", next);
      } catch (_e) {}
    }
  }

  function initTheme() {
    var initial = document.body.classList.contains("wp-iceblue") ? "iceblue" : "carbon";
    try {
      var q = new URLSearchParams(window.location.search).get("theme");
      if (q === "iceblue" || q === "white-blue" || q === "light") initial = "iceblue";
      else if (q === "carbon" || q === "dark") initial = "carbon";
      else {
        var saved = window.localStorage.getItem("sp8de_theme");
        if (saved === "iceblue" || saved === "carbon") initial = saved;
      }
    } catch (_e2) {}
    applyTheme(initial, false);

    var btns = document.querySelectorAll("[data-wp-theme]");
    for (var i = 0; i < btns.length; i++) {
      btns[i].addEventListener("click", function () {
        applyTheme(this.getAttribute("data-wp-theme") || "carbon", true);
      });
    }

    var printBtn = document.getElementById("btn-mono-print");
    if (printBtn) {
      printBtn.addEventListener("click", function () {
        window.print();
      });
    }
  }

  function initScrollSpyAndProgress() {
    var fill = document.getElementById("mono-progress-fill");
    var headings = document.querySelectorAll("main.paper h2[id]");
    var links = document.querySelectorAll(".mono-toc-link");

    function onScroll() {
      var docH = document.documentElement.scrollHeight - window.innerHeight;
      var pct = docH > 0 ? Math.min(100, Math.max(0, (window.scrollY / docH) * 100)) : 0;
      if (fill) fill.style.width = pct.toFixed(1) + "%";

      var activeId = headings.length ? headings[0].id : "";
      for (var i = 0; i < headings.length; i++) {
        if (headings[i].getBoundingClientRect().top <= 130) {
          activeId = headings[i].id;
        }
      }
      for (var j = 0; j < links.length; j++) {
        links[j].classList.toggle("is-active", links[j].getAttribute("href") === "#" + activeId);
      }
    }

    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  function initCutoffLab() {
    var input = document.getElementById("lab-modulus-input");
    var outLm = document.getElementById("lab-lm-val");
    var outTickets = document.getElementById("lab-tickets-val");
    var outTail = document.getElementById("lab-tail-val");
    var outBias = document.getElementById("lab-bias-val");
    if (!input || !outLm) return;

    function fmt(n) {
      return Math.floor(n).toLocaleString("en-US");
    }

    function update() {
      var m = parseInt(input.value, 10);
      if (!isFinite(m) || m < 2) m = 37;
      if (m > 2147483647) m = 2147483647;
      var tickets = Math.floor(TWO_POW_32 / m);
      var lm = tickets * m;
      var tail = TWO_POW_32 - lm;
      outLm.textContent = fmt(lm);
      outTickets.textContent = fmt(tickets);
      outTail.textContent = fmt(tail) + " / 2^32";
      outBias.textContent = "0.00000000% (EXACT)";
    }

    var presets = document.querySelectorAll("[data-lab-modulus]");
    for (var i = 0; i < presets.length; i++) {
      presets[i].addEventListener("click", function () {
        input.value = this.getAttribute("data-lab-modulus") || "37";
        for (var k = 0; k < presets.length; k++) presets[k].classList.toggle("active", presets[k] === this);
        update();
      });
    }
    input.addEventListener("input", update);
    update();
  }

  function initRatchetLab() {
    var epochEl = document.getElementById("lab-pqc-epoch");
    var wotsEl = document.getElementById("lab-pqc-wots");
    var statusEl = document.getElementById("lab-pqc-status");
    var btnShor = document.getElementById("btn-lab-shor");
    var btnLeak = document.getElementById("btn-lab-leak");
    var btnStep = document.getElementById("btn-lab-ratchet");
    if (!epochEl || !btnStep) return;

    var state = { epoch: 14, wots: 14, shor: false, leaked: false };

    function render() {
      epochEl.textContent = "Epoch #" + state.epoch;
      wotsEl.textContent = "wots_next_index = " + state.wots;
      if (state.leaked) {
        statusEl.textContent = "CK_e exposed -> Click Ratchet to heal";
      } else if (state.shor) {
        statusEl.textContent = "SAFE: ML-DSA-87 + SHA-256 WOTS+ (2/3)";
      } else {
        statusEl.textContent = "SAFE: 3 Families Active (P-256+ML-DSA+WOTS+)";
      }
      if (btnShor) btnShor.classList.toggle("active", state.shor);
      if (btnLeak) btnLeak.classList.toggle("active", state.leaked);
    }

    if (btnShor) {
      btnShor.addEventListener("click", function () {
        state.shor = !state.shor;
        render();
      });
    }
    if (btnLeak) {
      btnLeak.addEventListener("click", function () {
        state.leaked = true;
        render();
      });
    }
    btnStep.addEventListener("click", function () {
      state.epoch += 1;
      state.wots += 1;
      state.leaked = false;
      render();
    });
    render();
  }

  function initPadlockLab() {
    var stageEl = document.getElementById("lab-padlock-stage");
    var detailEl = document.getElementById("lab-padlock-detail");
    var btns = document.querySelectorAll("[data-padlock-step]");
    if (!stageEl || !btns.length) return;

    var STEPS = {
      "1": ["6/6 Locked (PK_shuf)", "All 52 Ristretto255 ciphertexts permuted sequentially with SPZK_SHUF_V2 NIZK."],
      "2": ["52 Independent Keys", "Batch Chaum-Pedersen DLEQ isolates every card slot s in 0..51."],
      "3": ["Hole Stripped in RAM", "5 peers post D_i,h; recipient strips final lock locally. Zero server plaintext."],
      "4": ["Mucked Bluff Sealed", "Board scalars released; hole scalar zeroized in RAM -> DDH secret forever."]
    };

    for (var i = 0; i < btns.length; i++) {
      btns[i].addEventListener("click", function () {
        var step = this.getAttribute("data-padlock-step") || "1";
        for (var k = 0; k < btns.length; k++) btns[k].classList.toggle("active", btns[k] === this);
        var info = STEPS[step] || STEPS["1"];
        stageEl.textContent = info[0];
        detailEl.textContent = info[1];
      });
    }
  }

  function boot() {
    initTheme();
    initScrollSpyAndProgress();
    initCutoffLab();
    initRatchetLab();
    initPadlockLab();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
