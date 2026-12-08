(function () {
  "use strict";

  var params = new URLSearchParams(window.location.search || "");
  var queryTheme = params.get("theme");
  var savedTheme = null;
  try {
    if (window.localStorage) {
      savedTheme =
        window.localStorage.getItem("sp8de_theme") ||
        window.localStorage.getItem("sp8de_wp_v53_theme");
    }
  } catch (_err) {}

  var initial = document.body.classList.contains("wp-iceblue") ? "iceblue" : "carbon";
  if (queryTheme === "iceblue" || queryTheme === "white-blue") {
    initial = "iceblue";
  } else if (queryTheme === "carbon") {
    initial = "carbon";
  } else if (savedTheme === "iceblue" || savedTheme === "carbon") {
    initial = savedTheme;
  }

  function applyTheme(mode, persist) {
    var next = mode === "iceblue" ? "iceblue" : "carbon";
    document.body.classList.toggle("wp-iceblue", next === "iceblue");
    document.body.classList.toggle("wp-carbon", next === "carbon");
    document.body.classList.toggle("theme-iceblue", next === "iceblue");
    document.body.classList.toggle("theme-carbon", next === "carbon");
    var metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute("content", next === "iceblue" ? "#ffffff" : "#07090d");
    }
    var printCss = document.getElementById("wp-print-theme");
    if (printCss) {
      printCss.setAttribute("href", next === "iceblue" ? "assets/wp-print-iceblue.css" : "assets/wp-print-carbon.css");
    }
    if (persist) {
      try {
        if (window.localStorage) {
          window.localStorage.setItem("sp8de_theme", next);
          window.localStorage.setItem("sp8de_wp_v53_theme", next);
        }
      } catch (_err) {}
    }
    document.querySelectorAll("[data-wp-theme]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-wp-theme") === next);
    });
    document.querySelectorAll("[data-src-carbon][data-src-ice]").forEach(function (img) {
      var src = next === "iceblue" ? img.getAttribute("data-src-ice") : img.getAttribute("data-src-carbon");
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

  applyTheme(initial, false);
})();
