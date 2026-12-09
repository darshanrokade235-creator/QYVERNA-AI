/* QYVERNA AI - shared front-end behaviour */
(function () {
  "use strict";

  /* ---------------- Theme (light / dark) ---------------- */
  const saved = localStorage.getItem("qyverna-theme") || localStorage.getItem("cg-theme") || "dark";
  document.documentElement.setAttribute("data-theme", saved);

  window.toggleTheme = function () {
    const now = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", now);
    localStorage.setItem("qyverna-theme", now);
    const icon = document.getElementById("theme-icon");
    if (icon) icon.className = now === "dark" ? "bi bi-moon-stars" : "bi bi-sun";
    document.dispatchEvent(new CustomEvent("themechange"));
  };

  /* ---------------- Sidebar (mobile) ---------------- */
  window.toggleSidebar = function () {
    document.querySelector(".sidebar")?.classList.toggle("open");
  };

  /* ---------------- Loader ---------------- */
  window.showLoader = function () { document.getElementById("loader")?.classList.add("show"); };
  window.hideLoader = function () { document.getElementById("loader")?.classList.remove("show"); };

  /* ---------------- Threat alert popup + sound ---------------- */
  window.threatAlert = function (label, confidence, recommendation) {
    const box = document.getElementById("threat-popup");
    if (!box) return;
    document.getElementById("tp-title").textContent = "\u26A0 " + label + " DETECTED (SIMULATED ALERT)";
    document.getElementById("tp-conf").textContent = "Uncalibrated Score: " + confidence + "%";
    document.getElementById("tp-rec").textContent = recommendation || "";
    box.classList.add("show");
    playAlertSound();
    clearTimeout(window.__tpTimer);
    window.__tpTimer = setTimeout(() => box.classList.remove("show"), 9000);
  };

  window.closeThreatPopup = function () {
    document.getElementById("threat-popup")?.classList.remove("show");
  };

  /* Short siren generated with the Web Audio API (no asset file needed). */
  window.playAlertSound = function () {
    if (localStorage.getItem("cg-sound") === "off") return;
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      const ctx = new Ctx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sawtooth";
      osc.frequency.setValueAtTime(660, ctx.currentTime);
      osc.frequency.linearRampToValueAtTime(300, ctx.currentTime + 0.35);
      osc.frequency.linearRampToValueAtTime(660, ctx.currentTime + 0.7);
      gain.gain.setValueAtTime(0.12, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.9);
      osc.connect(gain).connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.9);
    } catch (e) { /* audio blocked before user interaction - ignore */ }
  };

  window.toggleSound = function () {
    const off = localStorage.getItem("cg-sound") === "off";
    localStorage.setItem("cg-sound", off ? "on" : "off");
    const el = document.getElementById("sound-icon");
    if (el) el.className = off ? "bi bi-volume-up" : "bi bi-volume-mute";
  };

  /* ---------------- Chatbot ---------------- */
  window.toggleChat = function () {
    document.getElementById("chat-panel")?.classList.toggle("show");
  };

  window.sendChat = async function (event) {
    if (event) event.preventDefault();
    const input = document.getElementById("chat-input");
    const body = document.getElementById("chat-body");
    const text = input.value.trim();
    if (!text) return false;
    body.insertAdjacentHTML("beforeend", `<div class="msg me">${escapeHtml(text)}</div>`);
    input.value = "";
    body.scrollTop = body.scrollHeight;
    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text })
      });
      const data = await res.json();
      body.insertAdjacentHTML("beforeend",
        `<div class="msg bot">${escapeHtml(data.reply).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")}</div>`);
    } catch (e) {
      body.insertAdjacentHTML("beforeend", `<div class="msg bot">Assistant unavailable.</div>`);
    }
    body.scrollTop = body.scrollHeight;
    return false;
  };

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  window.escapeHtml = escapeHtml;

  /* ---------------- Chart.js defaults ---------------- */
  document.addEventListener("DOMContentLoaded", function () {
    if (window.Chart) {
      Chart.defaults.color = "#8ea3c0";
      Chart.defaults.borderColor = "rgba(140,160,190,.14)";
      Chart.defaults.font.family = "Segoe UI, Inter, system-ui, sans-serif";
    }
    const icon = document.getElementById("theme-icon");
    if (icon) icon.className = saved === "dark" ? "bi bi-moon-stars" : "bi bi-sun";
    const s = document.getElementById("sound-icon");
    if (s) s.className = localStorage.getItem("cg-sound") === "off" ? "bi bi-volume-mute" : "bi bi-volume-up";

    // Show the loader on any form submit that opts in
    document.querySelectorAll("form[data-loading]").forEach(f =>
      f.addEventListener("submit", () => window.showLoader()));
  });
})();
