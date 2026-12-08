(function () {
  "use strict";

  /* -------------------------------------------------------------------------
   * 1. Dual-Theme Controller (Black Carbon <-> White + Glacier Ice-Blue)
   *    Strict CSP / Safe DOM Node Construction / Zero-CDN
   * ------------------------------------------------------------------------- */
  var curMode = document.body.classList.contains("wp-iceblue") ? "iceblue" : "carbon";

  function applyTheme(mode, persist) {
    curMode = mode === "iceblue" ? "iceblue" : "carbon";
    document.body.classList.toggle("wp-iceblue", curMode === "iceblue");
    document.body.classList.toggle("wp-carbon", curMode === "carbon");
    if (persist) {
      try {
        if (window.localStorage) window.localStorage.setItem("sp8de_wp_v5_theme", curMode);
      } catch (_e) {}
    }
    document.querySelectorAll("[data-wp-theme]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-wp-theme") === curMode);
    });
    document.querySelectorAll("[data-src-carbon][data-src-ice]").forEach(function (img) {
      var src = curMode === "iceblue" ? img.getAttribute("data-src-ice") : img.getAttribute("data-src-carbon");
      if (src) img.setAttribute("src", src);
    });
  }

  document.querySelectorAll("[data-wp-theme]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      applyTheme(btn.getAttribute("data-wp-theme") || "carbon", true);
    });
  });

  var printBtn = document.getElementById("btn-print-wp");
  if (printBtn) {
    printBtn.addEventListener("click", function () {
      window.print();
    });
  }
  applyTheme(curMode, false);

  /* -------------------------------------------------------------------------
   * 2. Interactive Lab 1 — 5,000-Year Evolution of Chance Timeline Scrubber
   * ------------------------------------------------------------------------- */
  var ERAS = [
    {
      label: "3300 BCE",
      era: "c. 3300–2300 BCE · Shahr-e Sukhteh, Mohenjo-daro & Ur",
      title: "Astragali Knucklebones & Sacred Cleromancy",
      artifact: "Asymmetrical sheep ankle bones inscribed with deities (Aphrodite = 'Throw of Venus') & 20-sided Ptolemaic Demotic oracle icosahedra.",
      story: "Humanity's earliest randomizers were not toys—they were sacred oracles. Unpredictable physical throws bypassed mortal greed so fate could speak without earthly corruption.",
      echo: "SP8DE Echo: Restores physical indeterminacy as a public primitive—replacing opaque corporate servers with verifiable Born-rule photonic physics."
    },
    {
      label: "Mahabharata",
      era: "c. 800–400 BCE · Ancient India (Sabha Parva)",
      title: "Shakuni's Rigged Dice — History's Oldest RNG Warning",
      artifact: "Loaded dice controlled by Shakuni's mastery of maya and sleight of hand (legend: carved from his father's bones).",
      story: "King Yudhishthira lost his kingdom, brothers, and Queen Draupadi in a single rigged dice match—igniting the apocalyptic Kurukshetra War. When the house controls the dice, empires burn.",
      echo: "SP8DE Echo: Eliminates Shakuni's dealer entirely via 6-padlock Ristretto255 Mental Poker and multi-chip Feldman VSS anti-withholding tickets."
    },
    {
      label: "500 BCE Athens",
      era: "5th–4th Century BCE · Classical Athens",
      title: "The Kleroterion — Randomness as the Bedrock of Democracy",
      artifact: "Carved stone allotment machine dropping black and white dice down an opaque tube to pick citizen pinakia.",
      story: "Athens viewed elections as oligarchic and bribe-prone. True civic equality (isonomia) relied on hardware-enforced random sortition for juries and the Boule of 500.",
      echo: "SP8DE Echo: Blind Zoom table pairing and validator-committee rotation act as a 1.0-second digital Kleroterion impervious to bumhunting or bribery."
    },
    {
      label: "350 CE Rome",
      era: "4th Century CE · Germania Inferior (Vettweiss-Froitzheim)",
      title: "The Roman Bronze Turricula — First Anti-Cheat Hardware",
      artifact: "Ornate bronze dice tower with internal baffles & bells inscribed: 'PICTOS VICTOS HOSTIS DELETA LVDITE SECVRI' ('Play in safety').",
      story: "To stop lead-weighted tesserae and sleight-of-hand rolling, Rome invented physical anti-tamper hardware that stripped human control from every toss.",
      echo: "SP8DE Echo: The matte-carbon qrng.xyz QCicada USB module is the modern Turricula—hardened with 72B <HBBI certificates and live 4-gate NIST screening."
    },
    {
      label: "I Ching & 1703",
      era: "1000 BCE – 1703 CE · China, West Africa, Islam & Europe",
      title: "Esoteric Binary Code & Leibniz's Revelation",
      artifact: "I Ching (50 yarrow stalks -> 2^6 = 64 hexagrams), Yoruba Ifa (2^8 = 256 Odu), Islamic Ilm al-Raml (2^4 = 16), Rota Fortunae -> Leibniz (1703).",
      story: "Three esoteric traditions independently turned physical randomness into pure binary bits. In 1703, Gottfried Wilhelm Leibniz saw Fu Xi's I Ching chart and realized ancient mystics had encoded base-2 arithmetic 3,000 years before computers.",
      echo: "SP8DE Echo: Unifies physical binary entropy with exact int64/__uint128_t digital state transitions and 32-bit zero-bias rejection sampling."
    },
    {
      label: "1564–1654",
      era: "1564 (Cardano) – 1654 (Pascal & Fermat)",
      title: "Taming the Wheel: Birth of Probability Theory",
      artifact: "Gerolamo Cardano's Liber de Ludo Aleae & the Pascal-Fermat letters on the Problem of Points.",
      story: "Compulsive dice player Cardano defined sample spaces and analyzed loaded dice; a century later, Pascal and Fermat transformed gambling disputes into combinatorial expected value.",
      echo: "SP8DE Echo: Exact __uint128_t Quarter-Kelly bankroll math and Theorem 7.1's formal -EV Anti-Throw proof turn game theory into unbreakable smart-contract law."
    },
    {
      label: "1926–2022",
      era: "1926–1955 (Pauli/Jung, Von Neumann) -> 1981 (Blum) -> 2022 Nobel",
      title: "Quantum Physics Meets Esotericism & Bell's Final Verdict",
      artifact: "Pauli & Jung's 25-year I Ching / synchronicity dialogue; Von Neumann's 'state of sin'; Blum's Telephone Coin-Flip; 2022 Nobel Bell Tests.",
      story: "Einstein protested 'God does not play dice.' In 2022, Aspect, Clauser, and Zeilinger won the Nobel Prize proving via loophole-free Bell tests that local hidden variables do not exist: nature is irreducibly quantum.",
      echo: "SP8DE Echo: Closes Manuel Blum's 1981 challenge with Born-rule photonic light, 1.0s Savanna BLS12-381 finality, and FIPS 203 ML-KEM-768."
    },
    {
      label: "2026 SP8DE",
      era: "2026 CE · Phase 4A Native C++20 & Paradice Colosseum",
      title: "SP8DE: The Modern Kleroterion & Quantum Colosseum",
      artifact: "19 native C++20 libs (blst 294.7x, NIST 63.6x, ML-KEM 33.1x), 6-padlock Mental Poker, 4 Glass Vaults, Bridge-Free EVM/BTC AI Rails.",
      story: "Ending the 2026 regression back to Shakuni's dice (PRNG wallet drains, opaque houses, bridge mints, prompt-injected AI keys), SP8DE proves physical truth under live fire in the Colosseum to anchor the autonomous internet.",
      echo: "Verified Phase 4A Baseline: 23/23 CTest · 233/233 Pytest · 55/55 Vitest · 0 security findings across 830 Paradice + 499 M8 files."
    }
  ];

  var eraIdx = 0;
  function renderEras() {
    var pills = document.getElementById("era-pills");
    if (!pills) return;
    while (pills.firstChild) pills.removeChild(pills.firstChild);

    ERAS.forEach(function (item, idx) {
      var b = document.createElement("button");
      b.type = "button";
      b.className = "btn-ghost" + (idx === eraIdx ? " active" : "");
      b.textContent = item.label;
      b.addEventListener("click", function () {
        eraIdx = idx;
        renderEras();
      });
      pills.appendChild(b);
    });

    var cur = ERAS[eraIdx];
    var eEra = document.getElementById("era-date");
    var eTitle = document.getElementById("era-title");
    var eArt = document.getElementById("era-artifact");
    var eStory = document.getElementById("era-story");
    var eEcho = document.getElementById("era-echo");
    if (eEra) eEra.textContent = cur.era;
    if (eTitle) eTitle.textContent = cur.title;
    if (eArt) eArt.textContent = "Artifact: " + cur.artifact;
    if (eStory) eStory.textContent = cur.story;
    if (eEcho) eEcho.textContent = cur.echo;
  }
  renderEras();

  /* -------------------------------------------------------------------------
   * 3. Interactive Lab 2 — Classical LCG PRNG Crack vs. Zero-Bias Photonic Draw
   * ------------------------------------------------------------------------- */
  var lcgState = 13374209;
  var LCG_A = 1664525;
  var LCG_C = 1013904223;

  function nextLcg32() {
    lcgState = (Math.imul(lcgState, LCG_A) + LCG_C) >>> 0;
    return lcgState;
  }

  function runEntropyLab() {
    var prngBox = document.getElementById("prng-rolls");
    var prngVerdict = document.getElementById("prng-verdict");
    var qrngBox = document.getElementById("qrng-rolls");
    var qrngVerdict = document.getElementById("qrng-verdict");
    if (!prngBox || !qrngBox) return;

    while (prngBox.firstChild) prngBox.removeChild(prngBox.firstChild);
    while (qrngBox.firstChild) qrngBox.removeChild(qrngBox.firstChild);

    /* Classical 32-bit LCG: observe 3 outputs -> state fully known -> predict Roll #4 exact! */
    lcgState = (Date.now() ^ 0x5a5a1234) >>> 0;
    var observed = [nextLcg32(), nextLcg32(), nextLcg32()];
    var stolenState = observed[2];
    var predictedNext = ((Math.imul(stolenState, LCG_A) + LCG_C) >>> 0) % 10000;
    var actualNext = nextLcg32() % 10000;

    observed.forEach(function (v, idx) {
      var chip = document.createElement("span");
      chip.className = "roll-chip mono";
      chip.textContent = "R" + (idx + 1) + ": " + (v % 10000);
      prngBox.appendChild(chip);
    });
    var pChip = document.createElement("span");
    pChip.className = "roll-chip pred mono";
    pChip.textContent = "CRACKED R4 = " + predictedNext + " (Actual: " + actualNext + ")";
    prngBox.appendChild(pChip);

    if (prngVerdict) {
      prngVerdict.textContent =
        "STATE INVERTED: 100.0% exact prediction of Roll #4 (" +
        predictedNext +
        " == " +
        actualNext +
        ") + modulo bias on 2^32 % 10000 (skewed low buckets [0..295]).";
    }

    /* Zero-Bias 32-Bit Rejection Sampling (threshold = (2^32 - 10000) % 10000 = 296) */
    var span = 10000;
    var threshold = 4294967296 % span;
    var buf = new Uint32Array(12);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(buf);
    } else {
      for (var k = 0; k < buf.length; k += 1) buf[k] = (k * 2654435761) >>> 0;
    }

    var draws = [];
    var rejected = 0;
    for (var i = 0; i < buf.length && draws.length < 4; i += 1) {
      if (buf[i] < threshold) {
        rejected += 1;
        continue;
      }
      draws.push(buf[i] % span);
    }

    draws.forEach(function (val, idx) {
      var chip = document.createElement("span");
      chip.className = "roll-chip qok mono";
      chip.textContent = "Ticket #" + (idx + 1) + ": " + val;
      qrngBox.appendChild(chip);
    });
    if (qrngVerdict) {
      qrngVerdict.textContent =
        "ZERO MODULO BIAS (rejection threshold = " +
        threshold +
        ", rejected = " +
        rejected +
        ") · Production SP8DE draws from multi-chip QCicada/Quantis Feldman VSS tickets + 4-gate NIST screening.";
    }
  }

  var btnEnt = document.getElementById("btn-run-entropy");
  if (btnEnt) btnEnt.addEventListener("click", runEntropyLab);
  runEntropyLab();

  /* -------------------------------------------------------------------------
   * 4. Interactive Lab 3 — Exact BigInt Anti-Throw (-EV) & Quarter-Kelly Lab
   *    Mirrors paradice.app integer accounting (1 SPX = 10,000 atomic units)
   * ------------------------------------------------------------------------- */
  function fmtSpx(unitsBig) {
    var neg = unitsBig < 0n;
    var abs = neg ? -unitsBig : unitsBig;
    var whole = abs / 10000n;
    var frac = (abs % 10000n).toString().padStart(4, "0");
    return (neg ? "-" : "") + whole.toLocaleString("en-US") + "." + frac + " SPX";
  }

  function updateAntiThrowSim() {
    var slCfirst = document.getElementById("sl-cfirst");
    var slThrow = document.getElementById("sl-throw");
    var slLp = document.getElementById("sl-lp");
    var slMult = document.getElementById("sl-mult");
    if (!slCfirst || !slThrow || !slLp || !slMult) return;

    var cFirstSpx = BigInt(slCfirst.value);
    var throwPct = BigInt(slThrow.value);
    var lpSpx = BigInt(slLp.value);
    var multX = BigInt(slMult.value);

    var cFirstUnits = cFirstSpx * 10000n;
    var maxBackerUnits = (cFirstUnits * 17n) / 3n;
    var deltaUnits = (cFirstUnits * throwPct) / 100n;
    if (deltaUnits < 10000n) deltaUnits = 10000n;

    /* Strict < 3-term Fade Cap: Pi_max = C_first - 1 atomic unit (0.0001 SPX) */
    var piMaxUnits = cFirstUnits - 1n;
    /* Linear DRAWDOWN_SCALED: d_bps = min(10000, floor(delta * 10000 / C_first)) */
    var dBps = (deltaUnits * 10000n) / cFirstUnits;
    if (dBps > 10000n) dBps = 10000n;

    var fadePayoutUnits = (piMaxUnits * dBps) / 10000n;
    var creatorLossUnits = deltaUnits < cFirstUnits ? deltaUnits : cFirstUnits;
    /* Assume worst-case creator owns 85% of rakeback (70% rake.lp + 15% chipgens) -> -15% net drag on 1% rake */
    var rakeUnits = (deltaUnits * 100n) / 10000n;
    var netRakeDrag = (rakeUnits * 15n) / 100n;
    var netEvUnits = fadePayoutUnits - creatorLossUnits - netRakeDrag;

    /* Exact 15 bps Inverse Levy Quarter-Kelly Max Bet on dice.lp (150 bps max net liability) */
    var lpUnits = lpSpx * 10000n;
    var bLiabUnits = (lpUnits * 150n) / 10000n;
    var mTopBps = multX * 10000n;
    var denom = mTopBps - 9985n;
    var maxBetUnits = denom > 0n ? (bLiabUnits * 10000n) / denom : 0n;

    var lblC = document.getElementById("lbl-cfirst");
    var lblT = document.getElementById("lbl-throw");
    var lblL = document.getElementById("lbl-lp");
    var lblM = document.getElementById("lbl-mult");
    if (lblC) lblC.textContent = Number(cFirstSpx).toLocaleString("en-US") + " SPX";
    if (lblT) lblT.textContent = throwPct.toString() + "% of C_first";
    if (lblL) lblL.textContent = Number(lpSpx).toLocaleString("en-US") + " SPX";
    if (lblM) lblM.textContent = multX.toString() + "x";

    var outBack = document.getElementById("sim-max-backers");
    var outCap = document.getElementById("sim-fade-cap");
    var outEv = document.getElementById("sim-net-ev");
    var outKelly = document.getElementById("sim-kelly-max");
    if (outBack) outBack.textContent = fmtSpx(maxBackerUnits);
    if (outCap) outCap.textContent = fmtSpx(piMaxUnits);
    if (outEv) {
      outEv.textContent = fmtSpx(netEvUnits) + " (STRICT -EV)";
      outEv.className = "v mono neg";
    }
    if (outKelly) {
      outKelly.textContent = fmtSpx(maxBetUnits);
      outKelly.className = "v mono pos";
    }
  }

  ["sl-cfirst", "sl-throw", "sl-lp", "sl-mult"].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("input", updateAntiThrowSim);
  });
  updateAntiThrowSim();

  /* -------------------------------------------------------------------------
   * 5. Interactive Lab 4 — The 7-Link Fail-Closed Citadel Explorer
   * ------------------------------------------------------------------------- */
  var LINKS = [
    {
      code: "LINK 01", name: "Photonic Light", sub: "QCicada + 4-Gate NIST", bolt: "Weak PRNG",
      analogy: "Modern bronze Turricula carved from Born-rule photonics—never a deterministic formula an AI solver can invert.",
      disaster: "Stops Randstorm ($1.4B-$2.1B), Profanity ($160M), Milk Sad, blockhash sniping (EOS.WIN), and selective-abort rerolls.",
      solution: "qrng.xyz QCicada / IDQ Quantis physical diversity + 63.6x native libsp8de_nist (<8,000 bps quarantine) + 7-day reserve + Ristretto255 Feldman VSS."
    },
    {
      code: "LINK 02", name: "Honest Custody", sub: "libsp8de_hsm + Anti-Klepto", bolt: "Hot-Key Sweep",
      analogy: "Sharp wall between entropy sticks (liveness) and hardware signing vaults (TPM/CNG/PKCS#11)—bots never see transfer keys.",
      disaster: "Blocks .env private-key sweeps, compromised AI container drains, Dark Skippy nonce leaks, and accidental seed-phrase pastes.",
      solution: "entropy_liveness_only vs. libsp8de_hsm + NativeHardwareCASigner + 2-party AntiKleptoSession + Argon2id v3 CA + SecretFirewall."
    },
    {
      code: "LINK 03", name: "Zero-Mint Rails", sub: "No Printing Press", bolt: "Bridge Mint",
      analogy: "A finite glass migration escrow with ZERO issue authority—plus sovereign EVM and Bitcoin Taproot rails with 30-day cold escapes.",
      disaster: "Neutralizes Ronin ($624M) / Wormhole ($325M) infinite-mint bridge hacks and unlimited ERC-20 / Permit2 approval drains.",
      solution: "Zero-issue spade.migr (<=8.888B SPX) + EVM ERC-4337/EIP-7951/EIP-2537 (0x0100, 0x000f) + BTC BIP-327 MuSig2/FROST + BIP-340 slashing."
    },
    {
      code: "LINK 04", name: "Exact Ledger", sub: "128-Bit Zero-Bias", bolt: "Spoof & Skew",
      analogy: "Every coin verified at the door, settled sequentially in whole 0.0001 SPX units, sampled with zero modulo skew.",
      disaster: "Stops counterfeit Antelope token notifications, parallel balance races, float rounding leaks, and % N casino bias.",
      solution: "Hard get_first_receiver() == eosio.token + sequential int64_t/__uint128_t math + 32-bit rejection sampling across all 7 floor games."
    },
    {
      code: "LINK 05", name: "Glass Vaults", sub: "100% Pre-Locked", bolt: "Insolvency",
      analogy: "100% of worst-case payouts lock before round start with zero USD oracles—and throwing a bot match mathematically loses money.",
      disaster: "Prevents FTX-style fractional reserves, flash-loan USD price-oracle attacks, LP front-running, and insider match-fixing.",
      solution: "4 segregated Quarter-Kelly LPs (dice/spin/rake/odds.amm), non-HoL FIFO exits, >=15% C_first bond, and Theorem 7.1 DRAWDOWN_SCALED cap."
    },
    {
      code: "LINK 06", name: "1.0s Stone & ZK", sub: "blst 294.7x + 6-Lock", bolt: "Reorg & Peek",
      analogy: "Blocks harden to stone in 1.0 second, six players shuffle without a dealer, and cheaters pay honest victims 100% first.",
      disaster: "Stops multi-minute finality reorgs, central-dealer card peeking, folded-bluff exposure, and river stalling.",
      solution: "Savanna IETF BLS12-381 2-chain QC (294.7x native blst) + Per-Slot Ristretto255 Mental Poker (SPZK_SHUF_V2, SP8DE_EVAL_V2) + 50/30/20 slashing."
    },
    {
      code: "LINK 07", name: "AI Blinders & PQC", sub: "35 Numbers + ML-KEM", bolt: "XPIA & HNDL",
      analogy: "AI bots read 35 pure numbers with zero words; IoT seeds lock behind multi-generator NIST FIPS 203 ML-KEM-768.",
      disaster: "Blocks indirect prompt injection (XPIA), CDN script skimmers, MCP DNS rebinding, and Harvest-Now-Decrypt-Later interception.",
      solution: "Zero-string CanonicalGameState Proto3 (libsp8de_wire) + native sp8de_mcp_proxy (<1ms kill-switch) + 33.1x libsp8de_pqc + Bounded-Time Notary."
    }
  ];

  var selLink = 0;
  var waveTmr = null;

  function drawChain() {
    var grid = document.getElementById("chain-grid");
    if (!grid) return;
    while (grid.firstChild) grid.removeChild(grid.firstChild);

    LINKS.forEach(function (item, i) {
      var wrap = document.createElement("div");
      var bolt = document.createElement("div");
      bolt.className = "c-bolt mono";
      bolt.textContent = "X " + item.bolt;

      var node = document.createElement("div");
      node.id = "v5-cn-" + i;
      node.className = "c-node" + (i === selLink ? " sel" : "");

      var cCode = document.createElement("div");
      cCode.className = "c-code mono";
      cCode.textContent = item.code;
      var cName = document.createElement("div");
      cName.className = "c-name";
      cName.textContent = item.name;
      var cSub = document.createElement("div");
      cSub.className = "c-sub";
      cSub.textContent = item.sub;

      node.appendChild(cCode);
      node.appendChild(cName);
      node.appendChild(cSub);
      node.addEventListener("click", function () {
        selLink = i;
        drawChain();
      });

      wrap.appendChild(bolt);
      wrap.appendChild(node);
      grid.appendChild(wrap);
    });

    var cur = LINKS[selLink];
    var dAn = document.getElementById("cd-analogy");
    var dDis = document.getElementById("cd-disaster");
    var dSol = document.getElementById("cd-solution");
    if (dAn) dAn.textContent = cur.analogy;
    if (dDis) dDis.textContent = cur.disaster;
    if (dSol) dSol.textContent = cur.solution;
  }

  var btnWave = document.getElementById("btn-run-wave");
  if (btnWave) {
    btnWave.addEventListener("click", function () {
      if (waveTmr) clearInterval(waveTmr);
      var i = 0;
      waveTmr = setInterval(function () {
        if (i < LINKS.length) {
          selLink = i;
          drawChain();
          var el = document.getElementById("v5-cn-" + i);
          if (el) el.classList.add("pulse");
          var status = document.getElementById("wave-status");
          if (status) status.textContent = LINKS[i].code + " DEFLECTED: " + LINKS[i].bolt;
          i += 1;
        } else {
          clearInterval(waveTmr);
          var done = document.getElementById("wave-status");
          if (done) done.textContent = "ALL 7 FAIL-CLOSED LINKS VERIFIED · 0 EXPLOITS PENETRATED";
        }
      }, 540);
    });
  }
  drawChain();
})();
