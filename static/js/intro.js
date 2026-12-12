(function () {
  "use strict";

  var INTRO_DURATION_MS = 4000;
  var FADE_DURATION_MS = 700;

  var introTimer = null;
  var fadeTimer = null;
  var cleanedUp = false;

  function cleanupTimers() {
    if (introTimer !== null) {
      window.clearTimeout(introTimer);
      introTimer = null;
    }
    if (fadeTimer !== null) {
      window.clearTimeout(fadeTimer);
      fadeTimer = null;
    }
    cleanedUp = true;
  }

  function finishIntroImmediately(introEl, mainEl) {
    if (introEl) {
      introEl.style.display = "none";
      introEl.setAttribute("aria-hidden", "true");
    }
    if (mainEl) {
      mainEl.classList.add("is-visible");
    }
    document.documentElement.classList.remove("qyverna-intro-pending");
  }

  function startIntroSequence() {
    var introEl = document.getElementById("creators-intro");
    var mainEl = document.getElementById("main-home");
    if (!introEl || !mainEl) return;

    var alreadySeen = false;
    try {
      alreadySeen = window.sessionStorage.getItem("qyverna_intro_seen") === "1";
    } catch (e) {
      alreadySeen = false;
    }

    if (alreadySeen) {
      finishIntroImmediately(introEl, mainEl);
      return;
    }

    document.documentElement.classList.add("qyverna-intro-pending");
    introEl.setAttribute("aria-hidden", "false");

    introTimer = window.setTimeout(function () {
      if (cleanedUp) return;
      try {
        window.sessionStorage.setItem("qyverna_intro_seen", "1");
      } catch (e) {
        /* ignore storage restrictions */
      }

      introEl.classList.add("is-fading-out");
      mainEl.classList.add("is-revealing");
      document.documentElement.classList.remove("qyverna-intro-pending");

      fadeTimer = window.setTimeout(function () {
        finishIntroImmediately(introEl, mainEl);
        cleanupTimers();
      }, FADE_DURATION_MS);
    }, INTRO_DURATION_MS);
  }

  window.addEventListener("pagehide", cleanupTimers);
  window.addEventListener("beforeunload", cleanupTimers);

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startIntroSequence);
  } else {
    startIntroSequence();
  }
})();
