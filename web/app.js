(function () {
  const badge = document.getElementById("wasmStatus");
  const term = document.getElementById("terminalOut");
  const clockBadge = document.getElementById("clockBadge");
  const sourceBadge = document.getElementById("sourceBadge");
  const domainEl = document.getElementById("domain");
  const qtypeEl = document.getElementById("qtype");
  const blockEl = document.getElementById("blocklist");
  const sinkEl = document.getElementById("sinkMode");
  const failEl = document.getElementById("failPrimary");

  function callForwarder(extra) {
    if (typeof window.jmjDemoDispatch !== "function") return;
    const payload = Object.assign({
      domain: domainEl.value,
      qtype: qtypeEl.value,
      blocklist_csv: blockEl.value,
      sinkhole_mode: sinkEl.value,
      fail_primary: failEl.value === "true",
      advance_sec: 0
    }, extra || {});

    const res = JSON.parse(window.jmjDemoDispatch(JSON.stringify(payload)));
    clockBadge.textContent = "t = +" + res.now_offset_sec + "s";
    sourceBadge.textContent = res.source;

    if (res.error) {
      term.textContent = "net-dns-forwarder: " + res.error;
      return;
    }

    let text = res.trace_summary;
    if (res.wire_reply_hex) {
      text += "\n\n;; Compressed RFC 1035 Wire Reply (Hex):\n" + res.wire_reply_hex;
    }
    term.textContent = text;

    if (res.metrics) {
      document.getElementById("mHits").textContent = res.metrics.cache_hits;
      document.getElementById("mBlocked").textContent = res.metrics.blocked_queries;
      document.getElementById("mLocal").textContent = res.metrics.local_overrides;
      document.getElementById("mUpstream").textContent = res.metrics.upstream_queries;
    }
  }

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const p = btn.dataset.preset;
      if (p === "query") {
        domainEl.value = "api.jmjlabs.io";
        failEl.value = "false";
        callForwarder({ advance_sec: 0 });
      } else if (p === "ttl30") {
        domainEl.value = "api.jmjlabs.io";
        callForwarder({ advance_sec: 30 });
      } else if (p === "sinkhole") {
        domainEl.value = "pixel.ads.tracker.net";
        callForwarder({ advance_sec: 0 });
      } else if (p === "split") {
        domainEl.value = "vault.internal.jmjlabs";
        callForwarder({ advance_sec: 0 });
      } else if (p === "failover") {
        domainEl.value = "failover-test.jmjlabs.io";
        failEl.value = "true";
        callForwarder({ advance_sec: 0 });
      }
    });
  });

  document.getElementById("queryBtn").addEventListener("click", () => callForwarder({ advance_sec: 0 }));
  document.getElementById("flushBtn").addEventListener("click", () => callForwarder({ action: "flush" }));

  async function bootWasm() {
    try {
      const go = new Go();
      const result = await WebAssembly.instantiateStreaming(fetch("./demo.wasm"), go.importObject);
      go.run(result.instance);
      badge.textContent = "Go 1.27 WASM Active";
      badge.classList.add("ready");
      callForwarder({ advance_sec: 0 });
    } catch (err) {
      badge.textContent = "WASM Load Failed";
      term.textContent = "Unable to load demo.wasm: " + err.message;
    }
  }

  bootWasm();
})();
